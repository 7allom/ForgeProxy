//! Proxy screens (picture-12..15, 27, 58): Intercept, HTTP history, Match and replace, Proxy settings.

use crate::editor;
use crate::proxy::{self, Decision, HeldKind};
use crate::rewrite::{self, RuleType};
use crate::rules;
use crate::state::{App, Tab};
use crate::theme::{self, bold, EmptyIcon, Palette};
use crate::ui_core::sub_tabs;
use eframe::egui;
use egui::{FontId, RichText, Ui};
use std::sync::atomic::Ordering;

pub fn proxy(app: &mut App, ui: &mut Ui, p: &Palette) {
    sub_tabs(ui, p, Tab::Proxy.sub_views(), &mut app.proxy_sub);
    match app.proxy_sub {
        1 => history(app, ui, p),
        2 => websockets(app, ui, p),
        3 => match_replace(app, ui, p),
        4 => settings(app, ui, p),
        _ => intercept(app, ui, p),
    }
}

/// Open the proxy browser (used by every "Open browser" button and the globe icon).
pub fn open_browser(app: &mut App) {
    if !app.global.proxy.running.load(Ordering::SeqCst) && !start_listener(app) {
        return;
    }
    let port: u16 = app.global.proxy_port.trim().parse().unwrap_or(rules::PROXY_PORT);
    // with HTTPS interception on, let a Chromium-family browser trust the root CA by its key
    let decrypting = app.global.proxy.config().decrypt_https;
    let pin = app.global.ca.as_ref()
        .filter(|_| decrypting)
        .and_then(|ca| ca.spki_sha256_base64().ok());
    let unencrypted_warning = launch_warning(decrypting, pin.is_some());
    // the full message (browser, pin, restart note) goes to the Event log; the toolbar gets
    // a short status
    // Settings > Proxy > Browser: the binary, the profile, the extra flags and the page
    let profile = crate::browser::BrowserProfile {
        binary: app.global.settings.browser_binary.clone(),
        profile_dir: app.global.settings.browser_profile_dir.clone(),
        extra_args: app.global.settings.browser_extra_args.clone(),
        start_url: app.global.settings.browser_start_url.clone(),
    };
    let start = profile.url().to_string();
    app.global.proxy_msg = match crate::browser::open_with(app.global.proxy_host.trim(), port, &start, pin.as_deref(), &profile) {
        Ok(m) => {
            proxy::log(&app.global.proxy.events, m);
            match unencrypted_warning {
                Some(w) => {
                    proxy::log_warning(&app.global.proxy.events, w);
                    "Browser opened: HTTPS not intercepted (see Event log)".to_string()
                }
                None => "Browser opened (isolated profile)".to_string(),
            }
        }
        Err(e) => { proxy::log_error(&app.global.proxy.events, e); "Couldn't open a browser (see Event log)".to_string() }
    };
}

/// The Event log warning for "Open browser" when the launched browser's HTTPS won't be
/// intercepted: interception switched off, or on but without a root CA to pin.
fn launch_warning(decrypting: bool, have_pin: bool) -> Option<&'static str> {
    if !decrypting {
        Some("Browser launched with HTTPS interception disabled; HTTPS traffic will pass through uninspected.")
    } else if !have_pin {
        Some("Browser launched without a root CA (see Settings > Proxy > Root CA certificate); HTTPS traffic will pass through uninspected.")
    } else {
        None
    }
}

/// Start the primary proxy listener during app startup. If the configured port is already
/// bound by another process and the user did not explicitly pin `--port` on the command line,
/// automatically try the next few ports so the workbench opens with a working listener without
/// overwriting the user's saved port preference in `settings.json`.
pub fn start_listener_at_startup(app: &mut App) -> bool {
    let host = app.global.proxy_host.trim().to_string();
    let port_str = app.global.proxy_port.trim().to_string();
    let addr = match port_str.parse::<u16>() {
        Ok(port) => crate::upstream::authority(&host, port),
        Err(_) => format!("{host}:{port_str}"),
    };
    let opts = proxy::ListenerOptions { invisible: app.global.settings.proxy_invisible, ..Default::default() };
    let first_err = match proxy::start_with(app.global.proxy.clone(), addr.clone(), opts.clone(), app.global.proxy.running.clone(), app.global.proxy.stop.clone()) {
        Ok(()) => {
            app.global.proxy_msg.clear();
            if !proxy::is_loopback_interface(&app.global.proxy_host) {
                proxy::log_warning(&app.global.proxy.events, proxy::exposed_listener_warning(&app.global.proxy_host));
            }
            return true;
        }
        Err(e) => e,
    };

    if app.global.cli_proxy_port.is_none() {
        if let Ok(base_port) = port_str.parse::<u16>() {
            match std::net::TcpListener::bind(&addr) {
                Ok(probe) => {
                    // The port became free between bind attempts; drop probe and retry once.
                    drop(probe);
                    if start_listener(app) {
                        return true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    for offset in 1..=16u16 {
                        let Some(candidate) = base_port.checked_add(offset) else {
                            break;
                        };
                        let cand_addr = crate::upstream::authority(&host, candidate);
                        if proxy::start_with(
                            app.global.proxy.clone(),
                            cand_addr.clone(),
                            opts.clone(),
                            app.global.proxy.running.clone(),
                            app.global.proxy.stop.clone(),
                        )
                        .is_ok()
                        {
                            let cand_str = candidate.to_string();
                            app.global.proxy_port = cand_str.clone();
                            // Keep the fallback session-only so flush_user_settings() does not
                            // overwrite the user's saved default port in settings.json.
                            app.global.cli_proxy_port = Some(cand_str);
                            if !proxy::is_loopback_interface(&app.global.proxy_host) {
                                proxy::log_warning(&app.global.proxy.events, proxy::exposed_listener_warning(&app.global.proxy_host));
                            }
                            let msg = format!("Port {base_port} is in use — listening on {cand_addr}");
                            proxy::log_warning(&app.global.proxy.events, msg.clone());
                            app.global.proxy_msg = msg.clone();
                            app.toast(theme::NoticeKind::Warning, msg);
                            return true;
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }

    proxy::log_error(&app.global.proxy.events, first_err.clone());
    app.global.proxy_msg = first_err;
    false
}

pub fn start_listener(app: &mut App) -> bool {
    let host = app.global.proxy_host.trim();
    let port_str = app.global.proxy_port.trim();
    let addr = match port_str.parse::<u16>() {
        Ok(port) => crate::upstream::authority(host, port),
        Err(_) => format!("{host}:{port_str}"),
    };
    let opts = proxy::ListenerOptions { invisible: app.global.settings.proxy_invisible, ..Default::default() };
    app.global.proxy.stop.store(true, Ordering::SeqCst);
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.global.proxy.running = running.clone();
    app.global.proxy.stop = stop.clone();
    if let Err(e) = proxy::start_with(app.global.proxy.clone(), addr, opts, running, stop) {
        proxy::log_error(&app.global.proxy.events, e.clone());
        app.global.proxy_msg = e;
        false
    } else {
        app.global.proxy_msg.clear();
        if !proxy::is_loopback_interface(&app.global.proxy_host) {
            proxy::log_warning(&app.global.proxy.events, proxy::exposed_listener_warning(&app.global.proxy_host));
        }
        true
    }
}

/// Look up (or create) the runtime state for an additional listener by `id`.
pub fn extra_listener_runtime(app: &mut App, id: u64) -> usize {
    if let Some(i) = app.global.extra_listeners.iter().position(|l| l.id == id) {
        return i;
    }
    app.global.extra_listeners.push(crate::state::ExtraListenerRuntime::new(id));
    app.global.extra_listeners.len() - 1
}

/// Start an additional listener configured at `settings.extra_listeners[idx]`.
pub fn start_extra_listener(app: &mut App, idx: usize) -> bool {
    let Some(cfg) = app.global.settings.extra_listeners.get(idx).cloned() else { return false };
    let rt_idx = extra_listener_runtime(app, cfg.id);
    // Stop any previous thread and allocate fresh flags so an exiting accept loop
    // from an earlier run can never overwrite the new listener's `running` flag.
    app.global.extra_listeners[rt_idx].stop.store(true, Ordering::SeqCst);
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.global.extra_listeners[rt_idx].running = running.clone();
    app.global.extra_listeners[rt_idx].stop = stop.clone();
    let addr = crate::upstream::authority(cfg.host.trim(), cfg.port);
    let opts = proxy::ListenerOptions::from(&cfg);
    match proxy::start_with(app.global.proxy.clone(), addr, opts, running, stop) {
        Ok(()) => {
            app.global.extra_listeners[rt_idx].error.clear();
            if !proxy::is_loopback_interface(&cfg.host) {
                proxy::log_warning(&app.global.proxy.events, proxy::exposed_listener_warning(&cfg.host));
            }
            true
        }
        Err(e) => {
            proxy::log_error(&app.global.proxy.events, e.clone());
            app.global.extra_listeners[rt_idx].error = e;
            false
        }
    }
}

/// Stop an additional listener configured at `settings.extra_listeners[idx]`.
pub fn stop_extra_listener(app: &mut App, idx: usize) {
    let Some(id) = app.global.settings.extra_listeners.get(idx).map(|c| c.id) else { return };
    if let Some(rt) = app.global.extra_listeners.iter().find(|l| l.id == id) {
        rt.stop.store(true, Ordering::SeqCst);
        rt.running.store(false, Ordering::SeqCst);
    }
}

/// Summary of the front item in the Intercept queue.
struct HeldSummary {
    kind: HeldKind,
    url: String,
    note: String,
}

/// Load the front of the Intercept queue into the editor when it isn't there yet (a new
/// item reached the front); clear the editor when the queue is empty. Returns the front
/// item's summary, or None when nothing is held.
fn sync_held(app: &mut App) -> Option<HeldSummary> {
    let held = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner());
    match held.first() {
        Some(h) => {
            if app.project.held_loaded != Some(h.id) {
                app.project.held_edit = h.raw.clone();
                app.project.held_loaded = Some(h.id);
            }
            Some(HeldSummary { kind: h.kind, url: h.url.clone(), note: h.note.clone() })
        }
        None => {
            if app.project.held_loaded.take().is_some() {
                app.project.held_edit.clear();
            }
            None
        }
    }
}

fn held_kind_color(p: &Palette, kind: HeldKind) -> egui::Color32 {
    match kind {
        HeldKind::Request => p.accent,
        HeldKind::Response => p.badge_info,
        HeldKind::WebSocket(crate::websocket::Direction::ClientToServer) => p.post,
        HeldKind::WebSocket(crate::websocket::Direction::ServerToClient) => p.get,
    }
}

fn held_kind_short(kind: HeldKind) -> &'static str {
    match kind {
        HeldKind::Request => "Req",
        HeldKind::Response => "Resp",
        HeldKind::WebSocket(crate::websocket::Direction::ClientToServer) => "WS->S",
        HeldKind::WebSocket(crate::websocket::Direction::ServerToClient) => "WS->C",
    }
}

fn split_url_authority_path(url: &str) -> Option<(&str, &str)> {
    let (_, rest) = url.split_once("://")?;
    match rest.find('/') {
        Some(idx) => Some((&rest[..idx], &rest[idx..])),
        None => Some((rest, "/")),
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() > max_chars {
        let keep = max_chars.saturating_sub(3);
        format!("{}...", text.chars().take(keep).collect::<String>())
    } else {
        text.to_string()
    }
}

/// Compact pill label for the Intercept queue strip that prioritizes the endpoint path over the
/// scheme/host prefix so queued requests to the same host stay distinguishable at a glance.
fn queue_pill_label(idx: usize, kind: HeldKind, url: &str, multi_host: bool) -> String {
    let short_u = match split_url_authority_path(url) {
        Some((authority, path)) => {
            if !multi_host && path != "/" {
                truncate_chars(path, 34)
            } else if path == "/" {
                truncate_chars(&format!("{authority}/"), 34)
            } else {
                let host = truncate_chars(authority, 16);
                let path = truncate_chars(path, 22);
                format!("{host}{path}")
            }
        }
        None => truncate_chars(url, 34),
    };
    format!("#{} {} {short_u}", idx + 1, held_kind_short(kind))
}

fn intercept(app: &mut App, ui: &mut Ui, p: &Palette) {
    let (held_count, front_kind, queue_preview): (usize, Option<HeldKind>, Vec<(HeldKind, String)>) = {
        let held = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner());
        let front = held.first().map(|h| h.kind);
        let preview = held.iter().take(6).map(|h| (h.kind, h.url.clone())).collect();
        (held.len(), front, preview)
    };
    sync_held(app);
    ui.add_space(6.0);
    egui::Frame::new()
        .fill(p.deep)
        .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().interact_size.y = theme::TOOLBAR_H;
                ui.spacing_mut().button_padding.y = 3.0;
                let on = app.global.proxy.intercept.load(Ordering::SeqCst);
                let clicked = if on {
                    theme::primary_button(ui, p, "Intercept on").clicked()
                } else {
                    theme::plain_button(ui, p, "Intercept off", true).clicked()
                };
                if clicked {
                    toggle_intercept(app);
                }
                if theme::plain_button(ui, p, "Forward", held_count > 0).clicked() { forward(app); }
                if front_kind == Some(HeldKind::Request)
                    && theme::plain_button(ui, p, "Forward + resp", true)
                        .on_hover_text("Forward this request and hold its response when it arrives")
                        .clicked()
                {
                    forward_and_intercept_response(app);
                }
                if theme::plain_button(ui, p, "Drop", held_count > 0).clicked() { drop_held(app); }
                if held_count > 1 {
                    if theme::plain_button(ui, p, "Forward all", true).clicked() { forward_all(app); }
                    if theme::plain_button(ui, p, "Drop all", true).clicked() { drop_all(app); }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if held_count > 0 && !matches!(front_kind, Some(HeldKind::WebSocket(_))) {
                        crate::ui_inspector::toggle_button(ui, &mut app.global.inspector);
                    }
                    if theme::plain_button(ui, p, "Open browser", true).clicked() { open_browser(app); }
                    if !app.global.proxy_msg.is_empty() {
                        let is_err = app.global.proxy_msg.to_ascii_lowercase().contains("could not")
                            || app.global.proxy_msg.to_ascii_lowercase().contains("failed")
                            || app.global.proxy_msg.to_ascii_lowercase().contains("error")
                            || app.global.proxy_msg.to_ascii_lowercase().contains("cannot");
                        let msg_col = if is_err { p.error } else { p.disabled };
                        let room = (ui.available_width() - 8.0).clamp(0.0, 320.0);
                        if room > 40.0 {
                            ui.allocate_ui_with_layout(egui::vec2(room, theme::TOOLBAR_H), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add(egui::Label::new(RichText::new(&app.global.proxy_msg).size(theme::FONT_CAPTION).color(msg_col)).truncate())
                                    .on_hover_text(&app.global.proxy_msg);
                            });
                        }
                    }
                });
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.spacing_mut().interact_size.y = 22.0;
                ui.label(RichText::new("Hold:").size(theme::FONT_CAPTION).color(p.disabled));
                let cfg = app.global.proxy.config();
                let mut toggle_flag = |label: &str, cur: bool, tip: &str, apply: fn(&mut proxy::ProxyConfig, bool)| {
                    if theme::pill(ui, p, label, cur).on_hover_text(tip).clicked() {
                        app.global.proxy.update_config(|c| apply(c, !cur));
                    }
                };
                toggle_flag("Requests", cfg.intercept_requests, "Hold outgoing HTTP requests while Intercept is on", |c, v| c.intercept_requests = v);
                toggle_flag("Responses", cfg.intercept_responses, "Hold incoming HTTP responses while Intercept is on", |c, v| c.intercept_responses = v);
                toggle_flag("WS -> Server", cfg.intercept_ws_c2s, "Hold client-to-server WebSocket messages while Intercept is on", |c, v| c.intercept_ws_c2s = v);
                toggle_flag("WS -> Client", cfg.intercept_ws_s2c, "Hold server-to-client WebSocket messages while Intercept is on", |c, v| c.intercept_ws_s2c = v);
                if ui.checkbox(&mut app.intercept_only_in_scope, "Only in scope")
                    .on_hover_text("Hold only items inside Target > Scope; others forward immediately")
                    .changed()
                {
                    app.mark_config_dirty();
                }
                let has_include = app.target_scope.include.iter().any(|r| {
                    r.enabled && (!r.prefix.trim().is_empty() || (app.target_scope.advanced && r.has_parts()))
                });
                if app.intercept_only_in_scope && !has_include {
                    theme::status_badge(ui, p, "Scope empty", p.warning)
                        .on_hover_text("No include rules in Target > Scope; all traffic counts as in scope");
                }
                if held_count > 1 {
                    let summary = queue_preview
                        .iter()
                        .enumerate()
                        .map(|(i, (k, u))| format!("{}. [{}] {u}", i + 1, k.label()))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.label(RichText::new(format!("{held_count} waiting")).size(theme::FONT_CAPTION).color(p.accent))
                        .on_hover_text(summary);
                }
            });
        });
    ui.add_space(6.0);
    // the toolbar may just have forwarded, dropped or released items (Intercept off), so
    // look at the queue again rather than trusting `held_count`
    if let Some(front) = sync_held(app) {
        let (live_held_count, live_queue_preview): (usize, Vec<(HeldKind, String)>) = {
            let held = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner());
            (held.len(), held.iter().take(6).map(|h| (h.kind, h.url.clone())).collect())
        };
        if live_held_count > 1 {
            egui::Frame::new()
                .fill(p.deep)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::horizontal()
                        .id_salt("held_queue_strip")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    bold(format!("Queue ({live_held_count}):"), theme::FONT_CAPTION)
                                        .color(p.accent),
                                );
                                let first_host = live_queue_preview
                                    .first()
                                    .and_then(|(_, u)| split_url_authority_path(u).map(|(h, _)| h));
                                let multi_host = live_queue_preview
                                    .iter()
                                    .any(|(_, u)| split_url_authority_path(u).map(|(h, _)| h) != first_host);
                                for (idx, (k, u)) in live_queue_preview.iter().enumerate() {
                                    let tag = queue_pill_label(idx, *k, u, multi_host);
                                    let col = if idx == 0 {
                                        held_kind_color(p, *k)
                                    } else {
                                        p.disabled
                                    };
                                    theme::status_badge(ui, p, &tag, col)
                                        .on_hover_text(format!("[{}] {u}", k.label()));
                                }
                                if live_held_count > live_queue_preview.len() {
                                    ui.label(
                                        RichText::new(format!("+{} more", live_held_count - live_queue_preview.len()))
                                            .size(theme::FONT_CAPTION)
                                            .color(p.disabled),
                                    );
                                }
                            });
                        });
                });
            ui.add_space(4.0);
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            theme::status_badge(ui, p, front.kind.label(), held_kind_color(p, front.kind));
            let headline = if front.note.is_empty() {
                front.url.clone()
            } else {
                format!("{}  ({})", front.url, front.note)
            };
            ui.add(egui::Label::new(RichText::new(&headline).size(theme::FONT_UI).color(p.text)).truncate())
                .on_hover_text(&headline);
        });
        ui.add_space(4.0);
        let held = app.held_loaded.map_or(String::new(), |id| id.to_string());
        match front.kind {
            HeldKind::WebSocket(_) => {
                let inner_h = (ui.available_height() - 18.0).max(66.0);
                theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt(("held_ws", &held)).max_height(inner_h).auto_shrink([false, false]).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut app.held_edit)
                                .id_salt(("held_ws_edit", &held))
                                .font(FontId::monospace(theme::FONT_CODE))
                                .desired_width(f32::INFINITY)
                                .min_size(egui::vec2(ui.available_width(), inner_h))
                                .frame(false),
                        );
                    });
                });
            }
            HeldKind::Request | HeldKind::Response => {
                if front.kind == HeldKind::Request {
                    crate::ui_inspector::inspector_panel_editable(ui, p, &mut app.global.inspector, "intercept", &held, &mut app.project.held_edit, None);
                } else {
                    crate::ui_inspector::inspector_panel(ui, p, &mut app.global.inspector, "intercept", &held, "", Some(&app.project.held_edit));
                }
                let out = editor::message_editor(ui, p, "held", &mut app.held_edit, true, false, (ui.available_height() - 4.0).max(80.0));
                let cur = app.held_edit.clone();
                let label = if front.kind == HeldKind::Request { "Intercepted request" } else { "Intercepted response" };
                if let Some(c) = crate::ui_tools::attach_editable_context_menu(&out, &cur, app, crate::state::Tab::Proxy, &front.url, None, label) {
                    c.apply_to(&mut app.held_edit);
                }
            }
        }
        return;
    }
    let on = app.global.proxy.intercept.load(Ordering::SeqCst);
    let (title, text, cta) = if on {
        (
            "Intercept is on",
            "Requests, responses, and WebSocket messages matching the active rules stop here so you can edit, forward, or drop them.",
            "Open browser",
        )
    } else {
        (
            "Intercept is off",
            "Turn Intercept on to hold requests, responses, or WebSocket messages between the browser and target servers before forwarding.",
            "Turn Intercept on",
        )
    };
    let (_, clicked_cta) = theme::empty_state(ui, p, EmptyIcon::Intercept, title, text, Some(cta));
    if clicked_cta {
        if on {
            open_browser(app);
        } else {
            toggle_intercept(app);
        }
    }
}

pub fn toggle_intercept(app: &mut App) {
    let on = !app.global.proxy.intercept.load(Ordering::SeqCst);
    app.global.proxy.intercept.store(on, Ordering::SeqCst);
    if !on {
        forward_all(app);
    }
}

/// Forward the front item: as edited when the editor holds it, otherwise unchanged (say,
/// Ctrl+F from another tab before it was ever shown).
pub fn forward(app: &mut App) {
    let mut held = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner());
    if !held.is_empty() {
        let h = held.remove(0);
        let text = if app.project.held_loaded == Some(h.id) { app.project.held_edit.clone() } else { h.raw };
        let _ = h.reply.send(Decision::Forward(text));
    }
    app.project.held_loaded = None;
    app.project.held_edit.clear();
}

/// Forward the front request and hold its response when the server answers.
pub fn forward_and_intercept_response(app: &mut App) {
    let mut held = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner());
    if !held.is_empty() {
        let h = held.remove(0);
        let text = if app.project.held_loaded == Some(h.id) { app.project.held_edit.clone() } else { h.raw };
        let _ = h.reply.send(Decision::ForwardAndInterceptResponse(text));
    }
    app.project.held_loaded = None;
    app.project.held_edit.clear();
}

/// Forward every waiting item (the open editor's item as edited, the rest unchanged).
pub fn forward_all(app: &mut App) {
    for h in app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        let text = if app.project.held_loaded == Some(h.id) { app.project.held_edit.clone() } else { h.raw };
        let _ = h.reply.send(Decision::Forward(text));
    }
    app.project.held_loaded = None;
    app.project.held_edit.clear();
}

/// Drop every waiting item.
pub fn drop_all(app: &mut App) {
    for h in app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        let _ = h.reply.send(Decision::Drop);
    }
    app.project.held_loaded = None;
    app.project.held_edit.clear();
}

pub fn drop_held(app: &mut App) {
    let mut held = app.global.proxy.held.lock().unwrap_or_else(|e| e.into_inner());
    if !held.is_empty() {
        let h = held.remove(0);
        let _ = h.reply.send(Decision::Drop);
    }
    app.project.held_loaded = None;
    app.project.held_edit.clear();
}

/// Proxy > WebSockets: the frames captured on upgraded connections, and the payload of the
/// one picked.
///
/// Columns, as (minimum width, share of the spare width): #, Time, Host, Path, Direction,
/// Opcode, Length, Payload. The payload takes the slack, as the path does in HTTP history.
const WS_COLS: [(f32, f32); 8] = [(50.0, 0.0), (72.0, 0.0), (150.0, 0.0), (150.0, 0.0),
    (90.0, 0.0), (90.0, 0.0), (70.0, 0.0), (220.0, 1.0)];

#[derive(Clone, Default)]
struct WsFilterState {
    query: String,
    /// 0 = All, 1 = To server, 2 = To client
    direction: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WsSortCol {
    Id,
    Time,
    Host,
    Path,
    Direction,
    Opcode,
    Length,
    Payload,
}

#[derive(Clone, Copy)]
struct WsSortState {
    col: WsSortCol,
    asc: bool,
}

impl Default for WsSortState {
    fn default() -> Self {
        Self { col: WsSortCol::Id, asc: false }
    }
}

fn sort_ws_messages(messages: &mut [std::sync::Arc<crate::websocket::WsMessage>], sort: WsSortState) {
    messages.sort_by(|a, b| {
        let ord = match sort.col {
            WsSortCol::Id => a.id.cmp(&b.id),
            WsSortCol::Time => a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)),
            WsSortCol::Host => a.host.cmp(&b.host).then_with(|| a.id.cmp(&b.id)),
            WsSortCol::Path => a.path.cmp(&b.path).then_with(|| a.id.cmp(&b.id)),
            WsSortCol::Direction => a.direction.label().cmp(b.direction.label()).then_with(|| a.id.cmp(&b.id)),
            WsSortCol::Opcode => a.opcode.label().cmp(&b.opcode.label()).then_with(|| a.id.cmp(&b.id)),
            WsSortCol::Length => a.length.cmp(&b.length).then_with(|| a.id.cmp(&b.id)),
            WsSortCol::Payload => a.payload.cmp(&b.payload).then_with(|| a.id.cmp(&b.id)),
        };
        if sort.asc { ord } else { ord.reverse() }
    });
}

#[derive(Clone, PartialEq, Eq)]
struct WsRowsCacheKey {
    project_epoch: u64,
    total_len: usize,
    last_id: Option<usize>,
    direction: u8,
    query: String,
    sort_col: WsSortCol,
    sort_asc: bool,
}

#[derive(Clone)]
struct WsRowsCache {
    key: WsRowsCacheKey,
    rows: std::sync::Arc<Vec<std::sync::Arc<crate::websocket::WsMessage>>>,
    rebuilds: u64,
}

#[cfg(test)]
pub(crate) fn ws_rows_cache_rebuilds(ctx: &egui::Context) -> u64 {
    ctx.data(|d| d.get_temp::<WsRowsCache>(egui::Id::new("ws_rows_cache")))
        .map_or(0, |c| c.rebuilds)
}

fn websockets(app: &mut App, ui: &mut Ui, p: &Palette) {
    let (total_len, last_id) = {
        let guard = app.global.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner());
        (guard.len(), guard.last().map(|m| m.id))
    };
    let any_open = !app.global.proxy.ws_live.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
    // a connection that has opened but said nothing yet is still worth a composer
    if total_len == 0 && !any_open {
        let (_, open) = theme::empty_state(
            ui,
            p,
            EmptyIcon::History,
            "No WebSocket messages yet",
            "Frames sent over connections the proxy has upgraded will display here, both ways.",
            Some("Open browser"),
        );
        if open {
            open_browser(app);
        }
        return;
    }

    let filter_id = egui::Id::new("ws_filter_state");
    let mut ws_filter: WsFilterState = ui.ctx().data(|d| d.get_temp(filter_id)).unwrap_or_default();
    let sort_id = egui::Id::new("ws_sort_state");
    let mut ws_sort: WsSortState = ui.ctx().data(|d| d.get_temp(sort_id)).unwrap_or_default();
    let cache_id = egui::Id::new("ws_rows_cache");
    let cache_key = WsRowsCacheKey {
        project_epoch: app.global.project_epoch,
        total_len,
        last_id,
        direction: ws_filter.direction,
        query: ws_filter.query.clone(),
        sort_col: ws_sort.col,
        sort_asc: ws_sort.asc,
    };
    let filtered_messages: std::sync::Arc<Vec<std::sync::Arc<crate::websocket::WsMessage>>> =
        if let Some(hit) = ui
            .ctx()
            .data(|d| d.get_temp::<WsRowsCache>(cache_id))
            .filter(|c| c.key == cache_key)
        {
            hit.rows
        } else {
            let q_low = ws_filter.query.trim().to_ascii_lowercase();
            let mut built: Vec<std::sync::Arc<crate::websocket::WsMessage>> = {
                let guard = app.global.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .iter()
                    .filter(|m| {
                        let dir_ok = match ws_filter.direction {
                            1 => m.direction == crate::websocket::Direction::ClientToServer,
                            2 => m.direction == crate::websocket::Direction::ServerToClient,
                            _ => true,
                        };
                        if !dir_ok {
                            return false;
                        }
                        if q_low.is_empty() {
                            return true;
                        }
                        m.host.to_ascii_lowercase().contains(&q_low)
                            || m.path.to_ascii_lowercase().contains(&q_low)
                            || m.payload.to_ascii_lowercase().contains(&q_low)
                            || m.opcode.label().to_ascii_lowercase().contains(&q_low)
                    })
                    .cloned()
                    .collect()
            };
            sort_ws_messages(&mut built, ws_sort);
            let rows = std::sync::Arc::new(built);
            let prev_rebuilds = ui
                .ctx()
                .data(|d| d.get_temp::<WsRowsCache>(cache_id))
                .map_or(0, |c| c.rebuilds);
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    cache_id,
                    WsRowsCache {
                        key: cache_key,
                        rows: std::sync::Arc::clone(&rows),
                        rebuilds: prev_rebuilds.saturating_add(1),
                    },
                );
            });
            rows
        };

    egui::Frame::new()
        .fill(p.panel)
        .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.add(
                    egui::TextEdit::singleline(&mut ws_filter.query)
                        .id_salt("ws_filter_query")
                        .desired_width(200.0)
                        .hint_text("Filter host, path, payload…"),
                );
                if !ws_filter.query.is_empty()
                    && theme::compact_button(ui, p, "×", true).on_hover_text("Clear filter").clicked()
                {
                    ws_filter.query.clear();
                }
                theme::chrome_divider(ui, p);
                if pill(ui, p, "All", ws_filter.direction == 0).clicked() {
                    ws_filter.direction = 0;
                }
                if pill(ui, p, "To server", ws_filter.direction == 1).clicked() {
                    ws_filter.direction = 1;
                }
                if pill(ui, p, "To client", ws_filter.direction == 2).clicked() {
                    ws_filter.direction = 2;
                }
                let active_filter = !ws_filter.query.trim().is_empty() || ws_filter.direction != 0;
                let col = if filtered_messages.len() < total_len { p.accent } else { p.disabled };
                ui.label(
                    RichText::new(format!("Showing {} of {}", filtered_messages.len(), total_len))
                        .size(theme::FONT_CAPTION)
                        .color(col),
                );
                if active_filter && theme::compact_button(ui, p, "Reset", true).clicked() {
                    ws_filter = WsFilterState::default();
                }
            });
        });
    ui.ctx().data_mut(|d| d.insert_temp(filter_id, ws_filter.clone()));
    ui.add_space(4.0);

    // registered first, so it keeps the bottom of the tab and the detail pane sits above it
    compose_bar(app, ui, p);

    // the message being read, and the handshake it belongs to
    let selected = app.ws_sel.and_then(|id| filtered_messages.iter().find(|m| m.id == id)).cloned();
    let mut clicked = None;
    let mut close_ws = false;
    let mut send_to_ws_replay: Option<(usize, String, String, String, bool, Option<bool>)> = None;
    let avail = ui.available_height();
    if let Some(m) = &selected {
        let max_ws = (avail - 120.0).max(80.0);
        let min_ws = 120.0_f32.min(max_ws);
        egui::TopBottomPanel::bottom("ws_detail")
            .resizable(true)
            .default_height(260.0_f32.clamp(min_ws, max_ws))
            .min_height(min_ws)
            // the table above always keeps a usable height, however far this is dragged
            .max_height(max_ws)
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
            .show_separator_line(true)
            .show_inside(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::compact_button(ui, p, "×", true).on_hover_text("Close detail pane (Esc)").clicked() {
                            close_ws = true;
                        }
                        if theme::plain_button(ui, p, "WebSocket Replay", true).on_hover_text("Open this endpoint and message in WebSocket Replay").clicked() {
                            let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                            send_to_ws_replay = Some((m.entry_id, m.host.clone(), m.path.clone(), m.payload.clone(), is_bin, m.tls));
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.label(bold(format!("#{}", m.id), theme::FONT_UI).color(p.strong));
                            ui.label(RichText::new(m.direction.label()).color(direction_color(p, m.direction)));
                            ui.label(RichText::new(m.opcode.label()).color(p.text));
                            ui.label(RichText::new(format!("{} B · {} frame(s)", m.length, m.frames)).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                            if matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_)) {
                                ui.label(RichText::new("hex").size(theme::FONT_CAPTION).color(p.badge_info))
                                    .on_hover_text("Binary frame payload displayed as hex");
                            }
                            if m.compressed {
                                ui.label(RichText::new("compressed").size(theme::FONT_CAPTION).color(p.badge_info));
                            }
                            if m.truncated {
                                ui.label(RichText::new("truncated").size(theme::FONT_CAPTION).color(p.warning));
                            }
                        });
                    });
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("ws_detail_scroll")
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let h = (ui.available_height() - 4.0).max(0.0);
                        if h > 8.0 {
                            let _ = crate::editor::message_view(ui, p, "ws_payload", &m.payload, h);
                        }
                    });
            });
    }

    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        let table_h = ui.available_height().max(120.0);
        theme::fitted_table(ui, p, "ws_table", table_h, &WS_COLS, |ui, w| {
            let cols = [
                ("#", w[0], WsSortCol::Id),
                ("Time", w[1], WsSortCol::Time),
                ("Host", w[2], WsSortCol::Host),
                ("Path", w[3], WsSortCol::Path),
                ("Direction", w[4], WsSortCol::Direction),
                ("Opcode", w[5], WsSortCol::Opcode),
                ("Length", w[6], WsSortCol::Length),
                ("Payload", w[7], WsSortCol::Payload),
            ];
            if let Some(col) = theme::sort_header(ui, p, &cols, Some(ws_sort.col), ws_sort.asc) {
                if ws_sort.col == col {
                    ws_sort.asc = !ws_sort.asc;
                } else {
                    ws_sort.col = col;
                    ws_sort.asc = true;
                }
                ui.ctx().data_mut(|d| d.insert_temp(sort_id, ws_sort));
            }
            let sel = app.ws_sel;
            if filtered_messages.is_empty() && total_len > 0 {
                let (_, reset) = theme::empty_state(
                    ui,
                    p,
                    EmptyIcon::History,
                    "No matching WebSocket messages",
                    &format!("All {total_len} message(s) are hidden by the active filter."),
                    Some("Reset filters"),
                );
                if reset {
                    ui.ctx().data_mut(|d| d.insert_temp(filter_id, WsFilterState::default()));
                }
                return;
            }
            let mut scroll_to_idx: Option<usize> = None;
            if !app.has_modal_or_overlay() {
                let cur_idx = sel.and_then(|id| filtered_messages.iter().position(|m| m.id == id));
                if let Some(next_idx) = theme::table_arrow_nav(ui, filtered_messages.len(), cur_idx) {
                    clicked = Some(filtered_messages[next_idx].id);
                    scroll_to_idx = Some(next_idx);
                } else if sel.is_some() && app.global.drawer.is_none() && theme::detail_escape_pressed(ui) {
                    close_ws = true;
                }
            }
            egui::ScrollArea::vertical().id_salt("ws_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, filtered_messages.len(), |ui, range| {
                if let Some(idx) = scroll_to_idx {
                    theme::scroll_row_into_view(ui, idx);
                }
                for (i, m) in filtered_messages.iter().enumerate().skip(range.start).take(range.len()) {
                    let direction = m.direction.label();
                    let opcode = m.opcode.label();
                    // one line of the payload: a message with newlines in it must not make
                    // the row taller than every other one
                    let preview: String = m.payload.lines().next().unwrap_or("").chars().take(200).collect();
                    let is_sel = sel == Some(m.id);
                    let (row, cells) = theme::table_row_cells(ui, p, ("ws_row", m.id), w, theme::ROW_HEIGHT, is_sel, i % 2 == 1, None);
                    let text_col = if is_sel { p.selection_text } else { p.text };
                    let time_col = if is_sel { p.selection_text } else { p.disabled };
                    theme::cell_text(ui, cells[0], &m.id.to_string(), text_col);
                    theme::cell_text(ui, cells[1], &crate::history::time_of_day(m.time), time_col);
                    theme::cell_text(ui, cells[2], &m.host, text_col);
                    theme::cell_text(ui, cells[3], &m.path, text_col);
                    theme::cell_text(ui, cells[4], direction, direction_color(p, m.direction));
                    theme::cell_text(ui, cells[5], &opcode, text_col);
                    theme::cell_text(ui, cells[6], &m.length.to_string(), text_col);
                    theme::cell_text(ui, cells[7], &preview, text_col);
                    // named, so a row can be found by what it stands for rather than by where
                    // it happens to be drawn
                    row.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::Button,
                            true,
                            is_sel,
                            format!("Message #{} {direction} {opcode}", m.id),
                        )
                    });
                    if row.clicked() {
                        clicked = Some(m.id);
                    }
                    row.context_menu(|ui| {
                        if theme::context_menu_item(ui, p, "Send to WebSocket Replay", None, true).clicked() {
                            let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                            send_to_ws_replay = Some((m.entry_id, m.host.clone(), m.path.clone(), m.payload.clone(), is_bin, m.tls));
                            ui.close_menu();
                        }
                        if theme::context_menu_item(ui, p, "Copy payload", None, true).clicked() {
                            ui.ctx().copy_text(m.payload.clone());
                            ui.close_menu();
                        }
                    });
                }
            });
        });
    });
    // applied after the drawing, which borrows the app
    if close_ws {
        app.ws_sel = None;
    } else if let Some(id) = clicked {
        app.ws_sel = Some(id);
    }
    if let Some((entry_id, host, path, payload, is_bin, tls)) = send_to_ws_replay {
        let resolved_tls = tls.or_else(|| {
            app.global.history.row(entry_id).and_then(|e| {
                if e.url.starts_with("https://") || e.url.starts_with("wss://") {
                    Some(true)
                } else if e.url.starts_with("http://") || e.url.starts_with("ws://") {
                    Some(false)
                } else {
                    None
                }
            })
        });
        crate::actions::send_ws_to_replay(app, &host, &path, &payload, is_bin, resolved_tls);
    }
}

/// The bar for sending a message of your own on a connection that is still open.
///
/// Only the thread relaying a connection may write to it, so what is composed here is handed
/// to that thread rather than sent from the interface.
fn compose_bar(app: &mut App, ui: &mut Ui, p: &Palette) {
    let links = app.global.proxy.ws_live.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let target_id = egui::Id::new("ws_compose_target_entry");
    let mut picked_entry: Option<usize> = ui.ctx().data(|d| d.get_temp(target_id));
    if picked_entry.is_some_and(|eid| !links.iter().any(|l| l.entry_id == eid)) {
        picked_entry = None;
    }
    // the connection the message goes on: explicit picker choice when multiple sockets are open,
    // else the one the picked message belongs to when it is still open, else whichever is
    let on = picked_entry
        .and_then(|eid| links.iter().find(|l| l.entry_id == eid).cloned())
        .or_else(|| {
            app.ws_sel.and_then(|id| {
                let entry = {
                    let guard = app.global.proxy.ws_messages.lock().unwrap_or_else(|e| e.into_inner());
                    guard.iter().find(|m| m.id == id).map(|m| m.entry_id)
                }?;
                links.iter().find(|l| l.entry_id == entry).cloned()
            })
        })
        .or_else(|| links.first().cloned());

    egui::TopBottomPanel::bottom("ws_compose")
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(p.panel)
                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::symmetric(8, 6)),
        )
        .show_separator_line(false)
        .show_inside(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().interact_size.y = theme::TOOLBAR_H;
                if links.len() > 1 {
                    let active_eid = on.as_ref().map(|l| l.entry_id).unwrap_or(links[0].entry_id);
                    let active_lbl = links
                        .iter()
                        .find(|l| l.entry_id == active_eid)
                        .map(|l| format!("#{} {}{}", l.entry_id, l.host, l.path))
                        .unwrap_or_else(|| "Select socket".into());
                    let short_lbl = if active_lbl.chars().count() > 28 {
                        format!("{}…", active_lbl.chars().take(27).collect::<String>())
                    } else {
                        active_lbl.clone()
                    };
                    let mut chosen = active_eid;
                    egui::ComboBox::from_id_salt("ws_conn_picker")
                        .width(190.0)
                        .selected_text(short_lbl)
                        .show_ui(ui, |ui| {
                            for l in &links {
                                let label = format!("#{} {}{}", l.entry_id, l.host, l.path);
                                ui.selectable_value(&mut chosen, l.entry_id, label);
                            }
                        });
                    if chosen != active_eid {
                        ui.ctx().data_mut(|d| d.insert_temp(target_id, chosen));
                    }
                } else {
                    match &on {
                        Some(l) => {
                            let since = crate::history::time_of_day(l.opened);
                            let full = if since.is_empty() {
                                format!("{}{} open", l.host, l.path)
                            } else {
                                format!("{}{} open since {since}", l.host, l.path)
                            };
                            let short = if full.chars().count() > 34 {
                                format!("{}…", full.chars().take(33).collect::<String>())
                            } else {
                                full.clone()
                            };
                            theme::status_badge(ui, p, &short, p.success).on_hover_text(full);
                        }
                        None => {
                            theme::status_badge(ui, p, "No connection open", p.disabled);
                        }
                    }
                }
                let mut mode_idx = u8::from(app.ws_compose_binary);
                theme::segmented(ui, p, &["Text", "Binary"], &mut mode_idx);
                app.ws_compose_binary = mode_idx == 1;
                let mut send = false;
                let mut refocus = false;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let typed = app.ws_compose.trim();
                    let usable = if app.ws_compose_binary { is_hex(typed) } else { !typed.is_empty() };
                    let ready = on.is_some() && usable;
                    if theme::action_button(ui, p, "Send", ready, egui::vec2(72.0, theme::TOOLBAR_H))
                        .on_disabled_hover_text(if on.is_none() {
                            "No upgraded connection is open to send on"
                        } else if app.ws_compose_binary {
                            "Binary takes hex: pairs of 0-9 and a-f, spaces allowed"
                        } else {
                            "Nothing to send yet"
                        })
                        .clicked()
                    {
                        send = true;
                    }
                    if !app.ws_compose_msg.is_empty() {
                        ui.label(RichText::new(&app.ws_compose_msg).size(theme::FONT_CAPTION).color(p.warning));
                    }
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut app.project.ws_compose)
                            .id_salt("ws_compose_input")
                            .desired_width(ui.available_width().max(80.0))
                            .hint_text(if app.project.ws_compose_binary {
                                "Hex bytes (e.g. 48 65 6c 6c 6f) — Enter to send"
                            } else {
                                "Message to send (Enter to send)…"
                            }),
                    );
                    if ready && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        send = true;
                        refocus = true;
                    }
                    if refocus {
                        resp.request_focus();
                    }
                });
                if send {
                    if let Some(l) = &on {
                        let opcode = if app.ws_compose_binary {
                            crate::websocket::Opcode::Binary
                        } else {
                            crate::websocket::Opcode::Text
                        };
                        // bytes when it is meant as bytes and reads as hex, else the text itself
                        let payload = if app.ws_compose_binary {
                            crate::codec::hex_decode(&app.ws_compose)
                        } else {
                            app.ws_compose.as_bytes().to_vec()
                        };
                        let frame = crate::websocket::encode(opcode, &payload, Some(crate::websocket::masking_key()));
                        // a connection that has closed since the list was taken simply refuses
                        if l.send.send(frame).is_ok() {
                            app.ws_compose.clear();
                            app.ws_compose_msg.clear();
                        } else {
                            // said here, where it happened: `proxy_msg` is drawn by other
                            // sub-tabs and would never be seen from this one
                            app.ws_compose_msg = "That connection has closed.".into();
                        }
                    }
                }
            });
        });
}

/// Is this text a run of hex byte pairs, spaces allowed? The decoder drops anything else
/// without a word, so what it would make of the text is not a fair test of what was meant.
fn is_hex(s: &str) -> bool {
    let digits: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    !digits.is_empty() && digits.len() % 2 == 0 && digits.iter().all(char::is_ascii_hexdigit)
}

/// Which way a message went, in the colours the methods use: out and back.
fn direction_color(p: &Palette, d: crate::websocket::Direction) -> egui::Color32 {
    match d {
        crate::websocket::Direction::ClientToServer => p.post,
        crate::websocket::Direction::ServerToClient => p.get,
    }
}

fn history(app: &mut App, ui: &mut Ui, p: &Palette) {
    crate::ui_tools::capture_toolbar(app, ui, p);
    ui.add_space(4.0);
    if app.global.history.is_empty() {
        let (_, open) = theme::empty_state(ui, p, EmptyIcon::History, "HTTP history is empty",
            "This shows all HTTP traffic between the proxy browser and your target applications, even while intercept is off.", Some("Open browser"));
        if open { open_browser(app); }
        return;
    }
    crate::ui_tools::traffic_view(app, ui, p);
}

fn match_replace(app: &mut App, ui: &mut Ui, p: &Palette) {
    egui::ScrollArea::vertical().id_salt("mr_tab_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.add_space(8.0);
        theme::section_title(ui, p, "HTTP match and replace rules", "Use these settings to automatically replace parts of HTTP requests and responses passing through the Proxy (and sent from Repeater).");
        ui.add_space(6.0);
        rules_editor(app, ui, p, "mr_tab", false);
    });
}

/// Match-and-replace rules: side buttons, the rule table and an editor for the selected
/// rule. Used by Proxy > Match and replace and by Settings > Proxy. With `edit_button`
/// the editor opens from an "Edit" button (or "Add"); without it, selecting a rule opens it.
pub fn rules_editor(app: &mut App, ui: &mut Ui, p: &Palette, id: &str, edit_button: bool) {
    let editing_id = egui::Id::new(("mr_editing", id));
    let mut editing: bool = ui.data(|d| d.get_temp(editing_id)).unwrap_or(false);
    let n = app.mr_rules.len();
    let sel = app.mr_sel.filter(|&i| i < n);
    let mut dirty = false;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                app.mr_rules.push(rewrite::Rule::new(RuleType::RequestHeader));
                app.mr_sel = Some(app.mr_rules.len() - 1);
                editing = true;
                dirty = true;
            }
            if edit_button && theme::side_button(ui, p, "Edit", sel.is_some()).clicked() {
                editing = !editing;
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel { app.mr_rules.remove(i); app.mr_sel = None; editing = false; dirty = true; }
            }
            if theme::side_button(ui, p, "Up", sel.is_some_and(|i| i > 0)).clicked() {
                if let Some(i) = sel { app.mr_rules.swap(i, i - 1); app.mr_sel = Some(i - 1); dirty = true; }
            }
            if theme::side_button(ui, p, "Down", sel.is_some_and(|i| i + 1 < n)).clicked() {
                if let Some(i) = sel { app.mr_rules.swap(i, i + 1); app.mr_sel = Some(i + 1); dirty = true; }
            }
        });
        // (minimum width, share of the spare width) for Enabled, Item, Match, Replace, Type,
        // Case, Comment. "Item" holds the longest label, "Request first line".
        const COLS: [(f32, f32); 7] = [(64.0, 0.0), (124.0, 0.16), (120.0, 0.26), (140.0, 0.34), (60.0, 0.0), (44.0, 0.0), (100.0, 0.24)];
        theme::fitted_table(ui, p, ("mr_table", id), 230.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Enabled", w[0]), ("Item", w[1]), ("Match", w[2]), ("Replace", w[3]), ("Type", w[4]), ("Case", w[5]), ("Comment", w[6])]);
            egui::ScrollArea::vertical().id_salt(("mr_rows", id)).max_height(206.0).min_scrolled_height(206.0).auto_shrink([false, false]).show(ui, |ui| {
                for i in 0..app.mr_rules.len() {
                    let is_sel = sel == Some(i);
                    let (row, cells) = theme::table_row_cells(ui, p, ("mr_row", id, i), w, theme::WIDGET_ROW_HEIGHT, is_sel, i % 2 == 1, None);
                    let r = &mut app.mr_rules[i];
                    let fg = if is_sel { p.selection_text } else { p.text };
                    let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("mr_cb", id, i)).max_rect(cells[0]));
                    cb_ui.spacing_mut().interact_size.y = 18.0;
                    let cb_resp = cb_ui
                        .centered_and_justified(|ui| ui.checkbox(&mut r.enabled, ""))
                        .inner;
                    if cb_resp.changed() {
                        dirty = true;
                    }
                    theme::cell_text(ui, cells[1], r.kind.label(), fg);
                    theme::cell_text(ui, cells[2], &r.match_text, fg);
                    theme::cell_text(ui, cells[3], &r.replace_text, fg);
                    theme::cell_text(ui, cells[4], if r.regex { "Regex" } else { "Literal" }, fg);
                    theme::cell_text(ui, cells[5], if r.case_sensitive { "Aa" } else { "" }, fg);
                    theme::cell_text(ui, cells[6], &r.comment, fg);
                    if !cb_resp.clicked() && row.clicked() {
                        app.mr_sel = Some(i);
                    }
                    if row.double_clicked() {
                        editing = true;
                    }
                }
            });
        });
    });
    let show_editor = if edit_button { editing } else { true };
    if let Some(i) = app.mr_sel.filter(|&i| show_editor && i < app.mr_rules.len()) {
        ui.add_space(10.0);
        ui.label(bold("Edit selected rule", theme::FONT_UI).color(p.strong));
        ui.add_space(4.0);
        let field_w = (ui.available_width() - 150.0).clamp(160.0, 440.0);
        let r = &mut app.mr_rules[i];
        egui::Grid::new(("mr_edit", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Enabled:"); if ui.checkbox(&mut r.enabled, "").changed() { dirty = true; } ui.end_row();
            theme::grid_label(ui, p, "Type:");
            egui::ComboBox::from_id_salt(("mr_type", id)).selected_text(r.kind.label()).show_ui(ui, |ui| {
                for t in RuleType::ALL {
                    if ui.selectable_value(&mut r.kind, t, t.label()).clicked() {
                        r.case_sensitive = t.starts_case_sensitive();
                        dirty = true;
                    }
                }
            });
            ui.end_row();
            theme::grid_label(ui, p, "Match:");
            if ui.add(egui::TextEdit::singleline(&mut r.match_text).id_salt((id, i, "match")).desired_width(field_w).font(FontId::monospace(theme::FONT_CODE)))
                .on_hover_text("Header rules run line by line; blank adds a new header. First-line rules see e.g. \"GET /path HTTP/1.1\".")
                .changed() { dirty = true; }
            ui.end_row();
            theme::grid_label(ui, p, "Replace:");
            if ui.add(egui::TextEdit::singleline(&mut r.replace_text).id_salt((id, i, "replace")).desired_width(field_w).font(FontId::monospace(theme::FONT_CODE)))
                .on_hover_text("Leave blank to remove matching header lines")
                .changed() { dirty = true; }
            ui.end_row();
            theme::grid_label(ui, p, "Regex match:"); if ui.checkbox(&mut r.regex, "").changed() { dirty = true; } ui.end_row();
            theme::grid_label(ui, p, "Case sensitive:");
            if ui.checkbox(&mut r.case_sensitive, "")
                .on_hover_text("Off ignores case (e.g. user-agent matches User-Agent)")
                .changed() { dirty = true; }
            ui.end_row();
            theme::grid_label(ui, p, "In scope only:");
            if ui.checkbox(&mut r.in_scope_only, "")
                .on_hover_text("Only apply this rule to requests matching Target Scope")
                .changed() { dirty = true; }
            ui.end_row();
            theme::grid_label(ui, p, "Host filter:");
            if ui.add(
                egui::TextEdit::singleline(&mut r.host_pattern)
                    .id_salt((id, i, "host"))
                    .desired_width(field_w)
                    .font(FontId::monospace(theme::FONT_CODE))
                    .hint_text("Any host (or e.g. api.example.com / *.example.com)"),
            ).changed() { dirty = true; }
            ui.end_row();
            theme::grid_label(ui, p, "Comment:"); if ui.add(egui::TextEdit::singleline(&mut r.comment).id_salt((id, i, "comment")).desired_width(field_w)).changed() { dirty = true; } ui.end_row();
        });
    }
    if dirty {
        app.mark_config_dirty();
    }
    ui.data_mut(|d| d.insert_temp(editing_id, editing));
}

fn settings(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.add_space(8.0);
    theme::section_title(ui, p, "Proxy listener", "The proxy receives requests from your browser here. \"Open browser\" starts a browser already set to use it.");
    ui.add_space(8.0);
    let running = app.global.proxy.running.load(Ordering::SeqCst);
    ui.horizontal_wrapped(|ui| {
        ui.label("Interface:");
        ui.add_enabled(!running, egui::TextEdit::singleline(&mut app.global.proxy_host).desired_width(130.0));
        ui.label(":");
        ui.add_enabled(!running, egui::TextEdit::singleline(&mut app.global.proxy_port).desired_width(60.0));
        if running {
            if theme::plain_button(ui, p, "Stop", true).clicked() {
                app.global.proxy.stop.store(true, Ordering::SeqCst);
                app.global.proxy.running.store(false, Ordering::SeqCst);
            }
            theme::status_badge(ui, p, "Running", p.success);
        } else {
            if theme::primary_button(ui, p, "Start").clicked() { start_listener(app); }
            theme::status_badge(ui, p, "Stopped", p.disabled);
        }
        if theme::plain_button(ui, p, "Open browser", true).clicked() { open_browser(app); }
        if theme::plain_button(ui, p, "All proxy settings…", true).clicked() {
            app.global.show_settings = true;
            app.global.settings_page = crate::state::SettingsPage::Proxy;
        }
    });
    if !app.global.proxy_msg.is_empty() {
        ui.add_space(6.0);
        let kind = theme::infer_notice_kind(&app.global.proxy_msg);
        if theme::status_banner(ui, p, kind, &app.global.proxy_msg) {
            app.global.proxy_msg.clear();
        }
    }
    if !app.global.settings.extra_listeners.is_empty() {
        ui.add_space(12.0);
        theme::section_title(ui, p, "Additional listeners", "Configured in Settings > Proxy.");
        ui.add_space(4.0);
        let mut extra_toggle: Option<(usize, bool)> = None;
        for (idx, l) in app.global.settings.extra_listeners.iter().enumerate() {
            let live = app
                .global
                .extra_listeners
                .iter()
                .find(|rt| rt.id == l.id)
                .is_some_and(|rt| rt.running.load(Ordering::SeqCst));
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}:{}", l.host, l.port)).monospace().color(p.text));
                theme::status_badge(ui, p, if live { "Running" } else { "Stopped" }, if live { p.success } else { p.disabled });
                if l.invisible {
                    theme::status_badge(ui, p, "Invisible", p.badge_info);
                }
                if theme::compact_button(ui, p, if live { "Stop" } else { "Start" }, true).clicked() {
                    extra_toggle = Some((idx, !live));
                }
            });
        }
        if let Some((idx, start_it)) = extra_toggle {
            if start_it {
                start_extra_listener(app, idx);
            } else {
                stop_extra_listener(app, idx);
            }
        }
    }
    ui.add_space(14.0);
    theme::section_title(ui, p, "Request interception rule", "Which requests Intercept holds.");
    ui.add_space(4.0);
    let skipped = if app.skip_extensions.is_empty() { "none".to_string() } else { app.skip_extensions.iter().map(|e| format!(".{e}")).collect::<Vec<_>>().join(", ") };
    ui.add(egui::Label::new(RichText::new(format!("Skipped extensions: {skipped}")).size(theme::FONT_UI).color(p.text)).wrap());
    ui.add_space(12.0);
    theme::section_title(ui, p, "HTTPS & HTTP/2", "How encrypted and multiplexed traffic is handled.");
    ui.add_space(4.0);
    let decrypting = app.global.proxy.config().decrypt_https && app.global.tls_cache.is_some();
    let h2_state = if app.global.settings.protocol.enable_http2 { "enabled" } else { "disabled" };
    let text = if decrypting {
        format!("HTTPS interception is on (leaf certificates signed by the root CA). HTTP/2 (ALPN h2) is {h2_state}. Configure in Settings > Proxy and Settings > Network & TLS.")
    } else {
        format!("HTTPS traffic passes through as encrypted tunnels. HTTP/2 (ALPN h2) is {h2_state}. Enable Intercept HTTPS in Settings > Proxy and trust the root CA to inspect it.")
    };
    ui.add(egui::Label::new(RichText::new(text).size(theme::FONT_UI).color(p.text)).wrap());
}

// ---- Traffic filter ribbon (HTTP history, and the site map and Logger tables) ---------

/// The filter ribbon: search (with clear and Regex), Scope only, Hide static, Hide failed,
/// the status-class pills and "Showing X of Y requests". `shown` and `total` are the rows
/// left after filtering and the rows the view has.
pub fn filter_ribbon(app: &mut App, ui: &mut Ui, p: &Palette, shown: usize, total: usize, searching: bool) {
    filter_ribbon_with_trailing(app, ui, p, shown, total, searching, |_| {});
}

pub fn filter_ribbon_with_trailing(
    app: &mut App,
    ui: &mut Ui,
    p: &Palette,
    shown: usize,
    total: usize,
    searching: bool,
    trailing: impl FnOnce(&mut Ui),
) {
    let expr_mode = app.project.history_expr_mode || !app.project.history_filter.expression.is_empty();
    let f = &mut app.project.history_filter;
    egui::Frame::new()
        .fill(p.panel)
        .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(egui::CornerRadius::same(p.corner))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let bar_w = ui.max_rect().width();
            theme::wrapping_toolbar(ui, p, "history_filter_ribbon", 6.0, 4.0, |ui, bar| {
                if expr_mode {
                    bar.item(ui, |ui| {
                        expression_field(ui, p, &mut f.expression, "history_expression");
                    });
                } else {
                    bar.item(ui, |ui| {
                        // search, with an "×" to clear it; red while a regex doesn't compile
                        let bad = f.regex_error();
                        let hint = if f.is_regex { "Regex search" } else { "Search host, path, status…" };
                        let search_w = (bar_w * 0.28).clamp(140.0, 260.0).min((bar_w - 24.0).max(100.0));
                        ui.spacing_mut().item_spacing.x = 2.0;
                        let mut edit = egui::TextEdit::singleline(&mut f.search_term).id_salt("history_search").hint_text(hint).desired_width(search_w);
                        let tip = "Matches method, host, path, status code or MIME type (case-insensitive)";
                        if bad {
                            edit = edit.text_color(p.error);
                        }
                        let r = ui.add(edit).on_hover_text(tip);
                        if bad {
                            r.on_hover_text("Invalid regular expression");
                        }
                        if !f.search_term.is_empty()
                            && theme::close_button_sized(ui, p, 18.0, "Clear search").clicked()
                        {
                            f.search_term.clear();
                        }
                    });
                }
                bar.item(ui, |ui| {
                    if pill(ui, p, "Expr", expr_mode)
                        .on_hover_text("Switch between quick search and filter expression syntax (e.g. status == 4xx and method == POST)")
                        .clicked()
                    {
                        let next = !expr_mode;
                        app.project.history_expr_mode = next;
                        if next {
                            f.search_term.clear();
                        } else {
                            f.expression.clear();
                        }
                    }
                });
                if !expr_mode {
                    bar.item(ui, |ui| {
                        if pill(ui, p, ".* Regex", f.is_regex).on_hover_text("Regular expression search (case-insensitive)").clicked() {
                            f.is_regex = !f.is_regex;
                        }
                    });
                    bar.item(ui, |ui| {
                        if pill(ui, p, "In messages", f.search_messages).on_hover_text("Search the full requests and responses too: headers, parameters and bodies").clicked() {
                            f.search_messages = !f.search_messages;
                        }
                    });
                }
                bar.item(ui, |ui| {
                    if pill(ui, p, "Scope only", f.only_in_scope).on_hover_text("Only requests inside Target > Scope").clicked() {
                        f.only_in_scope = !f.only_in_scope;
                    }
                });
                bar.item(ui, |ui| {
                    let active_more = usize::from(f.only_highlighted)
                        + usize::from(f.only_annotated)
                        + usize::from(f.hide_static_assets)
                        + usize::from(f.hide_browser_noise)
                        + usize::from(f.hide_no_response)
                        + usize::from(!f.show_2xx || !f.show_3xx || !f.show_4xx || !f.show_5xx);
                    let filter_lbl = if active_more > 0 {
                        format!("Filter ({active_more})")
                    } else {
                        "Filter".to_string()
                    };
                    theme::menu_button(ui, p, "history_filter_pop", &filter_lbl, |ui| {
                        ui.set_min_width(180.0);
                        ui.checkbox(&mut f.only_highlighted, "Highlighted only");
                        ui.checkbox(&mut f.only_annotated, "Annotated only");
                        ui.separator();
                        ui.checkbox(&mut f.hide_static_assets, "Hide static assets");
                        ui.checkbox(&mut f.hide_browser_noise, "Hide browser noise");
                        ui.checkbox(&mut f.hide_no_response, "Hide failed / no response");
                        ui.separator();
                        ui.label(RichText::new("Status classes").size(theme::FONT_CAPTION).color(p.disabled));
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut f.show_2xx, "2xx");
                            ui.checkbox(&mut f.show_3xx, "3xx");
                            ui.checkbox(&mut f.show_4xx, "4xx");
                            ui.checkbox(&mut f.show_5xx, "5xx");
                        });
                    }).on_hover_text("Additional visibility and status-class filters");
                });
            });
            ui.add_space(2.0);
            let show_stacked = bar_w < 540.0;
            let mut meta = |ui: &mut Ui| {
                let col = if shown < total { p.accent } else { p.disabled };
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Showing {shown} of {total} requests"))
                            .size(theme::FONT_CAPTION)
                            .color(col),
                    )
                    .extend(),
                );
                if searching {
                    ui.add(egui::Spinner::new().size(theme::FONT_CAPTION));
                    ui.label(RichText::new("Searching messages…").size(theme::FONT_CAPTION).color(p.disabled));
                }
                let tool_non_default = app.project.history_tool_filter.as_deref() != Some("Proxy");
                if (!f.is_default_filter() || tool_non_default)
                    && theme::plain_button(ui, p, "Reset", true).on_hover_text("Reset filters").clicked()
                {
                    f.reset_filter();
                    app.project.history_expr_mode = false;
                    app.project.history_tool_filter = Some("Proxy".to_string());
                }
            };
            if show_stacked {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    meta(ui);
                });
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), trailing);
                });
            } else {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    meta(ui);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), trailing);
                });
            }
        });
}

/// A filter expression field (see `filter.rs`): red, with the problem on hover, while what is
/// typed doesn't parse; otherwise its tooltip says what can be written.
pub fn expression_field(ui: &mut Ui, p: &Palette, expression: &mut String, salt: &str) {
    let src = expression.trim();
    let problem = (!src.is_empty()).then(|| crate::filter::compiled(src).err()).flatten();
    let width = (ui.max_rect().width() * 0.28).clamp(180.0, 320.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        let mut edit = egui::TextEdit::singleline(expression)
            .id_salt(salt)
            .hint_text("Expression, e.g. status == 4xx and method == POST")
            .desired_width(width)
            .font(egui::FontId::monospace(theme::FONT_CODE));
        if problem.is_some() {
            edit = edit.text_color(p.error);
        }
        let r = ui.add(edit);
        match problem {
            Some(e) => {
                r.on_hover_text(e);
            }
            None => {
                r.on_hover_text(EXPRESSION_HELP);
            }
        }
        if !expression.is_empty()
            && theme::close_button_sized(ui, p, 18.0, "Clear expression").clicked()
        {
            expression.clear();
        }
    });
}

/// The filter expression field's tooltip: what can be written in it.
const EXPRESSION_HELP: &str = "Filter with an expression, joined by and / or / not, grouped with ( ):\n\
  method == POST and status >= 400\n\
  host contains api and not path ends .js\n\
  highlight == red or tag == idor or comment contains token\n\
  status == 5xx or resp.header(\"Set-Cookie\") contains samesite=none\n\n\
Fields: id, tool, method, host, path, url, status, length, mime, operation, elapsed,\n\
highlight, comment (or note), tag, req, resp, req.body, resp.body, req.header(\"Name\"), resp.header(\"Name\").\n\
Comparisons: == != contains starts ends matches < <= > >=. Text ignores case;\n\
put a value with spaces in double quotes. Fields of the messages are read from disk.";

fn pill(ui: &mut Ui, p: &Palette, label: &str, on: bool) -> egui::Response {
    theme::pill(ui, p, label, on)
}

/// What was chosen in a row's right-click menu.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum RowAction { AddToScope, RemoveFromScope, Highlight(Option<usize>), Send(crate::actions::SendTo), AddManualFinding, UseAsSession, CreateLoginMacro }

/// Draw a small highlight swatch chip (matching Organizer's palette swatches).
fn highlight_swatch(ui: &mut Ui, p: &Palette, colour: Option<egui::Color32>) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    match colour {
        Some(c) => {
            ui.painter().rect_filled(rect, 2.0, c);
        }
        None => {
            ui.painter().rect_stroke(rect, 2.0_f32, egui::Stroke::new(1.0_f32, p.border_subtle), egui::StrokeKind::Inside);
            ui.painter().line_segment([rect.left_bottom(), rect.right_top()], egui::Stroke::new(1.0_f32, p.disabled));
        }
    }
}

/// Shared "Highlight" context submenu used by HTTP history, Logger, and Site map rows.
/// Returns `Some(choice)` when the user clicks a colour (or `None` to clear).
pub fn highlight_submenu(ui: &mut Ui, p: &Palette, current: Option<usize>) -> Option<Option<usize>> {
    let mut picked = None;
    ui.menu_button("Highlight", |ui| {
        ui.set_min_width(132.0);
        let entry = |ui: &mut Ui, label: &str, col: Option<egui::Color32>, active: bool| -> bool {
            let mut clicked = false;
            ui.horizontal(|ui| {
                highlight_swatch(ui, p, col);
                let text = if active { bold(label, theme::FONT_UI).color(p.accent) } else { RichText::new(label).size(theme::FONT_UI).color(p.text) };
                if ui.selectable_label(active, text).clicked() {
                    clicked = true;
                }
            });
            clicked
        };
        if entry(ui, "None", None, current.is_none()) {
            picked = Some(None);
            ui.close_menu();
        }
        for (h, (name, col)) in theme::HIGHLIGHTS.iter().enumerate() {
            if entry(ui, name, Some(*col), current == Some(h)) {
                picked = Some(Some(h));
                ui.close_menu();
            }
        }
    });
    picked
}

/// Compact annotation bar (highlight colour, comment, tags) shown in traffic detail panes
/// (HTTP history, Logger, Site map). Changes write straight into the store and persist with the project.
pub fn annotation_bar(ui: &mut Ui, p: &Palette, store: &crate::store::Store, row: &crate::http::EntryRow, salt: &str) {
    let total_w = ui.available_width().max(180.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let current_col = row.highlight.and_then(|h| theme::HIGHLIGHTS.get(h)).map(|(_, c)| *c);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            highlight_swatch(ui, p, current_col);
            egui::ComboBox::from_id_salt((salt, "hl", row.id))
                .selected_text(row.highlight_name())
                .width(104.0)
                .show_ui(ui, |ui| {
                    ui.horizontal(|ui| {
                        highlight_swatch(ui, p, None);
                        if ui.selectable_label(row.highlight.is_none(), "None").clicked() {
                            store.set_highlight(row.id, None);
                        }
                    });
                    for (h, (name, col)) in theme::HIGHLIGHTS.iter().enumerate() {
                        ui.horizontal(|ui| {
                            highlight_swatch(ui, p, Some(*col));
                            if ui.selectable_label(row.highlight == Some(h), *name).clicked() {
                                store.set_highlight(row.id, Some(h));
                            }
                        });
                    }
                });
        });
        let mut comment = row.comment.clone();
        let comment_w = ((total_w - 140.0) * 0.55).clamp(120.0, 360.0);
        let comment_edit = ui.add(
            egui::TextEdit::singleline(&mut comment)
                .id_salt((salt, "comment", row.id))
                .desired_width(comment_w)
                .hint_text("Comment…"),
        );
        if comment_edit.changed() {
            store.set_comment(row.id, comment);
        }
        // Keep a short-lived draft for comma-separated tags so typing a trailing comma isn't
        // eaten between keystrokes; reset whenever another entry is opened or tags change externally.
        let draft_id = egui::Id::new((salt, "tags_draft"));
        let canonical = row.tags.join(", ");
        let mut draft: (usize, String, String) = ui
            .data(|d| d.get_temp(draft_id))
            .unwrap_or((row.id, canonical.clone(), canonical.clone()));
        if draft.0 != row.id || draft.2 != canonical {
            draft = (row.id, canonical.clone(), canonical.clone());
        }
        let tags_w = ((total_w - 140.0) * 0.42).clamp(100.0, 260.0);
        let tags_edit = ui.add(
            egui::TextEdit::singleline(&mut draft.1)
                .id_salt((salt, "tags", row.id))
                .desired_width(tags_w)
                .hint_text("Tags (comma-separated)…"),
        );
        if tags_edit.changed() {
            let parsed = crate::http::EntryRow::parse_tags(&draft.1);
            draft.2 = parsed.join(", ");
            store.set_tags(row.id, parsed);
        }
        if tags_edit.lost_focus() {
            draft.1 = draft.2.clone();
        }
        ui.data_mut(|d| d.insert_temp(draft_id, draft));
    });
}

#[derive(Clone)]
struct CachedHistoryEntry {
    project_epoch: u64,
    history_rev: u64,
    id: usize,
    entry: Option<std::sync::Arc<crate::http::HttpEntry>>,
}

/// Load a history entry from SQLite with per-context caching keyed by `(project_epoch, history_rev, id)`
/// so detail panes and open context menus do not re-query SQLite at 60 Hz.
pub(crate) fn load_history_cached(
    ctx: &egui::Context,
    app: &App,
    id: usize,
) -> Option<std::sync::Arc<crate::http::HttpEntry>> {
    let history_rev = app.global.history.revision();
    let cache_id = egui::Id::new("cached_history_entry");
    if let Some(hit) = ctx.data(|d| d.get_temp::<CachedHistoryEntry>(cache_id)) {
        if hit.project_epoch == app.global.project_epoch
            && hit.history_rev == history_rev
            && hit.id == id
        {
            return hit.entry;
        }
    }
    let entry = app.global.history.load(id);
    ctx.data_mut(|d| {
        d.insert_temp(
            cache_id,
            CachedHistoryEntry {
                project_epoch: app.global.project_epoch,
                history_rev,
                id,
                entry: entry.clone(),
            },
        );
    });
    entry
}

/// Right-click menu for a history row or site map item. The scope and routing choices can't
/// change the app while it is drawing, so they are returned for `scope_menu_apply` to carry
/// out; a registered program is started where it is picked, which needs nothing undrawn.
#[allow(dead_code)]
pub fn scope_menu_pick(ui: &mut Ui, app: &mut App, e: &crate::http::EntryRow, prefix: &str) -> Option<RowAction> {
    scope_menu_pick_for(ui, app, e, prefix, crate::state::Tab::Proxy)
}

/// Right-click menu for a traffic row in `source_tab`, hiding any redundant link to `source_tab`.
pub fn scope_menu_pick_for(
    ui: &mut Ui,
    app: &mut App,
    e: &crate::http::EntryRow,
    prefix: &str,
    source_tab: crate::state::Tab,
) -> Option<RowAction> {
    use crate::actions::SendTo;
    let in_scope = app.target_scope.is_in_scope(&crate::actions::entry_url(e));
    let mut pick = None;
    let pal = theme::palette(if ui.visuals().dark_mode { theme::ThemeMode::DarkWorkstation } else { theme::ThemeMode::LightWorkstation });
    let dim = pal.disabled;
    ui.set_max_width(320.0);
    ui.add(egui::Label::new(RichText::new(prefix).monospace().size(theme::FONT_CAPTION).color(dim)).truncate());
    ui.separator();
    if let Some(hl) = highlight_submenu(ui, &pal, e.highlight) {
        pick = Some(RowAction::Highlight(hl));
    }
    ui.separator();
    if theme::context_menu_item(ui, &pal, "Add to scope", None, true).clicked() { pick = Some(RowAction::AddToScope); }
    if theme::context_menu_item(ui, &pal, "Remove from scope", None, in_scope).on_disabled_hover_text("Already out of scope").clicked() {
        pick = Some(RowAction::RemoveFromScope);
    }
    ui.separator();
    for (label, to) in crate::ui_tools::traffic_context_menu_targets(source_tab) {
        if to == SendTo::Comparer {
            if theme::context_menu_item(ui, &pal, "Send request to Comparer", None, true).clicked() { pick = Some(RowAction::Send(SendTo::ComparerRequest)); }
            if theme::context_menu_item(ui, &pal, "Send response to Comparer", None, true).clicked() { pick = Some(RowAction::Send(SendTo::Comparer)); }
        } else if theme::context_menu_item(ui, &pal, label, None, true).clicked() {
            pick = Some(RowAction::Send(to));
        }
    }
    ui.separator();
    // Cached per (project_epoch, history_rev, id) so an open menu does not hit SQLite every frame.
    let full = load_history_cached(ui.ctx(), app, e.id);
    if theme::context_menu_item(ui, &pal, "Copy as cURL", None, full.is_some()).on_hover_text("Copy the request as a curl command").clicked() {
        if let Some(full) = &full {
            ui.ctx().copy_text(crate::actions::entry_as_curl(full));
        }
        ui.close_menu();
    }
    if theme::context_menu_item(ui, &pal, "Open in Terminal", None, full.is_some())
        .on_hover_text("Open an interactive terminal with $URL, $HOST, $REQ, $RES, $PROXY, and $CA_CERT exported")
        .clicked()
    {
        if let Some(full) = &full {
            let ctx = crate::tooling::tool_context(
                &crate::actions::entry_url(e),
                &crate::actions::raw_request(full),
                &full.response.text(),
            );
            crate::actions::open_in_terminal(app, ctx);
        }
        ui.close_menu();
    }
    if theme::context_menu_item(ui, &pal, "Add manual finding…", None, full.is_some())
        .on_hover_text("Record a manual finding pre-filled from this exchange")
        .clicked()
    {
        pick = Some(RowAction::AddManualFinding);
    }
    if source_tab == crate::state::Tab::Proxy {
        ui.separator();
        if theme::context_menu_item(ui, &pal, "Use as session…", None, full.is_some())
            .on_hover_text("Extract cookies, Bearer token, or API-key headers into ForgeProxy auth")
            .clicked()
        {
            pick = Some(RowAction::UseAsSession);
        }
        let multi_ids: Vec<usize> = if app.history_multi_sel.contains(&e.id) && app.history_multi_sel.len() > 1 {
            app.history_multi_sel.iter().copied().collect()
        } else {
            vec![e.id]
        };
        let macro_label = if multi_ids.len() > 1 {
            format!("Create login macro ({} requests)…", multi_ids.len())
        } else {
            "Create login macro…".into()
        };
        let macro_ok = full.is_some() && (1..=8).contains(&multi_ids.len());
        if theme::context_menu_item(ui, &pal, &macro_label, None, macro_ok)
            .on_hover_text("Synthesize a multi-step LoginMacro from 1-8 selected HTTP history requests")
            .clicked()
        {
            pick = Some(RowAction::CreateLoginMacro);
        }
    }
    // the same programs the editors and viewers offer, so a row's menu is not the poorer for
    // being a row's menu
    if let Some(full) = &full {
        crate::ui_tools::append_external_tools_menu(
            ui,
            app,
            &crate::actions::entry_url(e),
            &crate::actions::raw_request(full),
            &full.response.text(),
        );
    }
    if pick.is_some() { ui.close_menu(); }
    pick
}

pub fn scope_menu_apply(app: &mut App, e: &crate::http::EntryRow, prefix: &str, action: RowAction) {
    match action {
        RowAction::AddToScope => {
            app.target_scope.add(prefix);
            app.mark_config_dirty();
        }
        RowAction::RemoveFromScope => {
            app.target_scope.remove(prefix, &crate::actions::entry_url(e));
            app.mark_config_dirty();
        }
        RowAction::Highlight(h) => {
            app.global.history.set_highlight(e.id, h);
        }
        RowAction::Send(to) => {
            if let Some(full) = app.global.history.load(e.id) {
                crate::actions::send_to(app, &full, to);
            }
        }
        RowAction::AddManualFinding => {
            if let Some(full) = app.global.history.load(e.id) {
                let draft = crate::state::ManualFindingDraft::from_exchange(
                    &crate::actions::entry_url(e),
                    &e.method,
                    &crate::actions::raw_request(&full),
                    &full.response.text(),
                    Some(e.id),
                );
                crate::ui_dash::open_manual_finding(app, draft);
            }
        }
        RowAction::UseAsSession => {
            if let Some(full) = app.global.history.load(e.id) {
                let resp = full.response.text();
                let resp_opt = (!resp.is_empty()).then_some(resp.as_ref());
                app.project.auth_capture_modal = Some(crate::ui_auth_modals::AuthCaptureDraft::from_exchange(
                    &crate::actions::entry_url(e),
                    &crate::actions::raw_request(&full),
                    resp_opt,
                ));
            }
        }
        RowAction::CreateLoginMacro => {
            let mut ids: Vec<usize> = if app.history_multi_sel.contains(&e.id) && app.history_multi_sel.len() > 1 {
                app.history_multi_sel.iter().copied().collect()
            } else {
                vec![e.id]
            };
            ids.sort_unstable();
            ids.truncate(8);
            let mut exchanges = Vec::new();
            for id in ids {
                if let Some(full) = app.global.history.load(id) {
                    let resp = full.response.text();
                    exchanges.push((
                        crate::actions::entry_url(&full),
                        crate::actions::raw_request(&full),
                        (!resp.is_empty()).then(|| resp.into_owned()),
                    ));
                }
            }
            if !exchanges.is_empty() {
                app.project.macro_builder_modal = Some(crate::ui_auth_modals::MacroBuilderDraft::from_exchanges(&exchanges));
            }
        }
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn browser_launch_warnings() {
        assert_eq!(launch_warning(true, true), None, "the default: intercepted, nothing to warn about");
        assert_eq!(launch_warning(false, false), Some("Browser launched with HTTPS interception disabled; HTTPS traffic will pass through uninspected."));
        assert_eq!(launch_warning(false, true), launch_warning(false, false), "the pin isn't used when interception is off");
        assert!(launch_warning(true, false).unwrap().contains("without a root CA"));
    }
    use crate::history::{status_class, HistoryFilter};
    use crate::http::{EntryRow, HttpEntry};

    fn entry(url: &str, status: &str) -> HttpEntry {
        let (host, path) = crate::http::split_url(url);
        HttpEntry {
            row: EntryRow { id: 0, tool: "Proxy".into(), method: "GET".into(), host, path, status: status.into(), length: 0,
                mime: "text/html".into(), url: url.into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: Default::default(), response: Default::default(),
        }
    }

    #[test]
    fn status_classes() {
        let class = |s: &str| status_class(&entry("http://a.test/", s));
        assert_eq!(class("200 OK"), Some(2));
        assert_eq!(class("404 Not Found"), Some(4));
        // CONNECT tunnels: the handshake answered 200 (and so did older recordings)
        assert_eq!(class("200 (Tunnel)"), Some(2));
        assert_eq!(class("Tunnel (encrypted)"), Some(2));
        // no response at all
        assert_eq!(class(crate::http::CONNECTION_FAILED), None);
        assert_eq!(class("— (transport error)"), None);
        assert_eq!(class(""), None);
    }

    #[test]
    fn connect_tunnels_are_2xx_responses() {
        let scope = crate::scope::TargetScope::default();
        let skip = crate::rules::default_skip_extensions();
        let tunnel = entry("https://a.test/", "200 (Tunnel)");
        let failed = entry("https://c.test/", crate::http::CONNECTION_FAILED);
        let hide_failed = HistoryFilter { hide_no_response: true, ..Default::default() };
        assert!(hide_failed.matches(&tunnel, &scope, &skip, &Default::default()));
        assert!(!hide_failed.matches(&failed, &scope, &skip, &Default::default()));
        let no_2xx = HistoryFilter { show_2xx: false, ..Default::default() };
        assert!(!no_2xx.matches(&tunnel, &scope, &skip, &Default::default()));
        assert!(no_2xx.matches(&failed, &scope, &skip, &Default::default()), "rows without a status aren't affected by the status pills");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Held;
    use crate::test_utils::assert_table;
    use std::sync::mpsc::{channel, Receiver};

    /// An app on Proxy > Intercept with Intercept on (no listener, no real config).
    fn intercept_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, Some("/dev/null".into()), None, false);
        app.global.tab = crate::state::Tab::Proxy;
        app.proxy_sub = 0;
        app.global.proxy.intercept.store(true, Ordering::SeqCst);
        (ctx, app)
    }

    fn hold(app: &App, path: &str) -> Receiver<Decision> {
        let (tx, rx) = channel();
        let raw = format!("GET {path} HTTP/1.1\nHost: shop.test\n\n");
        app.global.proxy.held.lock().unwrap().push(Held {
            id: crate::proxy::next_held_id(),
            kind: HeldKind::Request,
            raw,
            url: format!("http://shop.test{path}"),
            note: String::new(),
            reply: tx,
        });
        rx
    }

    /// One full frame of the app with these input events; returns the accessibility update.
    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Option<egui::accesskit::TreeUpdate> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 800.0))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| crate::ui_core::frame(app, ctx)).platform_output.accesskit_update
    }

    /// Centre of the widget labelled `label`, from a frame's accessibility tree.
    fn find(update: &Option<egui::accesskit::TreeUpdate>, label: &str) -> egui::Pos2 {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let r = nodes.iter().find(|(_, n)| n.label() == Some(label)).and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no widget labelled {label:?}"));
        egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32)
    }

    /// Click `label` (press and release over a frame each), the way a user would.
    fn click(ctx: &egui::Context, app: &mut App, label: &str) {
        // settle the layout, then find the button where it's drawn
        frame(ctx, app, vec![]);
        let at = find(&frame(ctx, app, vec![]), label);
        let button = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        frame(ctx, app, vec![button(false)]);
        frame(ctx, app, vec![]);
    }

    #[test]
    fn turning_intercept_off_with_a_held_request_does_not_panic() {
        let (ctx, mut app) = intercept_app();
        let rx = hold(&app, "/cart");
        frame(&ctx, &mut app, vec![]);
        assert!(app.held_edit.contains("/cart"), "the held request is shown");
        // the toolbar button empties the queue mid-frame; the view below must cope
        click(&ctx, &mut app, "Intercept on");
        assert!(!app.global.proxy.intercept.load(Ordering::SeqCst));
        assert!(app.global.proxy.held.lock().unwrap().is_empty());
        assert!(matches!(rx.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/cart")), "released unchanged");
        assert_eq!(app.held_loaded, None);
        assert!(app.held_edit.is_empty());
    }

    #[test]
    fn forwarding_or_dropping_the_last_request_does_not_panic() {
        let (ctx, mut app) = intercept_app();
        let rx = hold(&app, "/one");
        click(&ctx, &mut app, "Forward");
        assert!(matches!(rx.try_recv(), Ok(Decision::Forward(_))));
        let rx = hold(&app, "/two");
        click(&ctx, &mut app, "Drop");
        assert!(matches!(rx.try_recv(), Ok(Decision::Drop)));
        assert!(app.global.proxy.held.lock().unwrap().is_empty());
        assert_eq!(app.held_loaded, None);
    }

    #[test]
    fn queue_emptied_between_frames_shows_the_idle_view() {
        let (ctx, mut app) = intercept_app();
        let _rx = hold(&app, "/a");
        frame(&ctx, &mut app, vec![]);
        assert!(app.held_loaded.is_some());
        app.global.proxy.held.lock().unwrap().clear();
        frame(&ctx, &mut app, vec![]);
        assert_eq!(app.held_loaded, None);
        assert!(app.held_edit.is_empty());
    }

    #[test]
    fn forward_sends_the_edit_only_for_the_request_it_belongs_to() {
        let (ctx, mut app) = intercept_app();
        let rx1 = hold(&app, "/first");
        frame(&ctx, &mut app, vec![]);
        app.held_edit = app.held_edit.replace("/first", "/edited");
        forward(&mut app);
        assert!(matches!(rx1.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/edited")));
        // the next request was never shown (e.g. Ctrl+F from another tab): forwarded as is
        let rx2 = hold(&app, "/second");
        forward(&mut app);
        assert!(matches!(rx2.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/second") && !raw.contains("/edited")));
    }

    #[test]
    fn switching_intercept_off_keeps_the_edit_in_progress() {
        let (ctx, mut app) = intercept_app();
        let rx = hold(&app, "/first");
        frame(&ctx, &mut app, vec![]);
        app.held_edit = app.held_edit.replace("/first", "/edited");
        toggle_intercept(&mut app);
        assert!(matches!(rx.try_recv(), Ok(Decision::Forward(raw)) if raw.contains("/edited")));
    }

    #[test]
    fn queue_pills_show_distinct_endpoint_paths_on_same_host() {
        let u1 = "https://juice-shop.example.com:3000/rest/user/whoami";
        let u2 = "https://juice-shop.example.com:3000/rest/products/search?q=apple";
        let p1 = queue_pill_label(0, HeldKind::Request, u1, false);
        let p2 = queue_pill_label(1, HeldKind::Request, u2, false);
        assert_eq!(p1, "#1 Req /rest/user/whoami");
        assert_eq!(p2, "#2 Req /rest/products/search?q=apple");
        assert_ne!(p1, p2);

        // Multi-host queues keep both a bounded host and the endpoint path visible.
        let pm = queue_pill_label(0, HeldKind::Request, u1, true);
        assert!(pm.contains("/rest/user/whoami"), "multi-host pill should keep path: {pm}");
        assert!(!pm.contains("https://"), "pill should omit scheme: {pm}");

        // Root path retains the host so it isn't reduced to "/".
        let root = queue_pill_label(0, HeldKind::Response, "http://127.0.0.1:3001/", false);
        assert_eq!(root, "#1 Resp 127.0.0.1:3001/");
    }

    /// Every label a frame's accessibility tree carries, menus included.
    fn labels(update: &Option<egui::accesskit::TreeUpdate>) -> Vec<String> {
        update
            .as_ref()
            .expect("accesskit output")
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().map(str::to_string))
            .collect()
    }

    /// Centre of the first row of the table whose header holds `column`. Table cells are
    /// painted rather than laid out, so there is no node of their own to find: inside a table
    /// well the rows follow the header with no spacing between them, so the first one sits one
    /// half-row below the header's bottom edge.
    fn first_row_under(update: &Option<egui::accesskit::TreeUpdate>, column: &str) -> egui::Pos2 {
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let r = nodes
            .iter()
            .find(|(_, n)| n.label() == Some(column))
            .and_then(|(_, n)| n.bounds())
            .unwrap_or_else(|| panic!("no column header labelled {column:?}"));
        egui::pos2(((r.x0 + r.x1) / 2.0) as f32, r.y1 as f32 + theme::ROW_HEIGHT / 2.0)
    }

    /// An app on Proxy > HTTP history with one recorded exchange to right-click.
    fn history_app() -> (egui::Context, App) {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1; // HTTP history
        let entry = crate::test_utils::HttpFixture::get("shop.test", "/orders")
            .with_response("200 OK", "{\"orders\":[]}")
            .into_history_entry(1, "Proxy");
        app.global.history.push(entry);
        (ctx, app)
    }

    /// A registered program that can run, by the name its menu entry carries.
    fn tool(name: &str) -> crate::tooling::ExternalTool {
        crate::tooling::ExternalTool { name: name.into(), command: "/bin/echo".into(), ..Default::default() }
    }

    /// Right-click at `at` and return the labels of the frame the menu goes up in.
    ///
    /// That frame is the one the click completes in, which for a traffic row is also the frame
    /// it is selected in: the detail pane the selection opens moves the table out from under
    /// the menu and closes it again, so there is no later frame to read it from.
    fn right_click_labels(ctx: &egui::Context, app: &mut App, at: egui::Pos2) -> Vec<String> {
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, app, vec![egui::Event::PointerMoved(at), button(true)]);
        labels(&frame(ctx, app, vec![button(false)]))
    }

    /// Right-click the first row of HTTP history and return what the menu offers.
    fn history_row_menu(ctx: &egui::Context, app: &mut App) -> Vec<String> {
        frame(ctx, app, vec![]);
        let at = first_row_under(&frame(ctx, app, vec![]), "Host");
        let open = right_click_labels(ctx, app, at);
        assert_eq!(app.history_sel, Some(1), "the right-click landed on the history row");
        assert!(open.iter().any(|l| l == "Add to scope"), "the row's menu is open: {open:?}");
        open
    }

    /// A program registered in the Automation tab belongs on a history row's right-click menu,
    /// not only on the menus the message editors and viewers put up.
    #[test]
    fn a_history_row_offers_the_programs_the_user_registered() {
        let (ctx, mut app) = history_app();
        app.global.settings.external_tools = vec![
            tool("Header survey"),
            crate::tooling::ExternalTool { command: String::new(), ..tool("Unfinished") },
        ];
        let open = history_row_menu(&ctx, &mut app);
        assert!(
            open.iter().any(|l| l == "Header survey"),
            "the registered program is offered on the row's menu: {open:?}"
        );
        assert!(!open.iter().any(|l| l == "Unfinished"), "nor one that cannot run: {open:?}");
        assert!(
            !open.iter().any(|l| l == crate::ui_tools::MENU_TOOLS_SUBMENU),
            "and one program needs no submenu to hold it: {open:?}"
        );
    }

    #[test]
    fn history_multiselect_shift_command_and_filter_pruning() {
        let (ctx, mut app) = history_app();
        app.global.history.push(
            crate::test_utils::HttpFixture::get("shop.test", "/profile")
                .with_response("200 OK", "ok")
                .into_history_entry(2, "Proxy"),
        );
        app.global.history.push(
            crate::test_utils::HttpFixture::get("other.test", "/health")
                .with_response("200 OK", "ok")
                .into_history_entry(3, "Proxy"),
        );

        let first = first_row_under(&frame(&ctx, &mut app, vec![]), "Host");
        let row2 = egui::pos2(first.x, first.y + theme::ROW_HEIGHT);
        let row3 = egui::pos2(first.x, first.y + theme::ROW_HEIGHT * 2.0);

        // Plain click selects row 1
        frame(
            &ctx,
            &mut app,
            vec![
                egui::Event::PointerMoved(first),
                egui::Event::PointerButton {
                    pos: first,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        frame(
            &ctx,
            &mut app,
            vec![egui::Event::PointerButton {
                pos: first,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert_eq!(app.history_sel, Some(1));
        assert!(app.history_multi_sel.is_empty());

        // Shift+click row 3 selects 1..=3
        let shift_mods = egui::Modifiers { shift: true, ..Default::default() };
        let run_with_mods = |app: &mut App, events: Vec<egui::Event>, modifiers: egui::Modifiers| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 800.0))),
                events,
                modifiers,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| crate::ui_core::frame(app, ctx));
        };
        run_with_mods(
            &mut app,
            vec![
                egui::Event::PointerMoved(row3),
                egui::Event::PointerButton {
                    pos: row3,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: shift_mods,
                },
            ],
            shift_mods,
        );
        run_with_mods(
            &mut app,
            vec![egui::Event::PointerButton {
                pos: row3,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: shift_mods,
            }],
            shift_mods,
        );
        assert_eq!(app.history_multi_sel.iter().copied().collect::<Vec<_>>(), vec![1, 2, 3]);

        // Cmd/Ctrl+click row 2 toggles it off
        let cmd_mods = egui::Modifiers { command: true, ..Default::default() };
        run_with_mods(
            &mut app,
            vec![
                egui::Event::PointerMoved(row2),
                egui::Event::PointerButton {
                    pos: row2,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: cmd_mods,
                },
            ],
            cmd_mods,
        );
        run_with_mods(
            &mut app,
            vec![egui::Event::PointerButton {
                pos: row2,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: cmd_mods,
            }],
            cmd_mods,
        );
        assert_eq!(app.history_multi_sel.iter().copied().collect::<Vec<_>>(), vec![1, 3]);

        // Filtering out `other.test` prunes id 3 from history_multi_sel
        app.history_filter.search_term = "shop.test".into();
        let _ = frame(&ctx, &mut app, vec![]);
        assert_eq!(app.history_multi_sel.iter().copied().collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn history_context_menu_offers_session_capture_and_macro_builder() {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1;
        let mut entry = crate::test_utils::HttpFixture::get("api.shop.test", "/me")
            .with_response("200 OK", "{\"ok\":true}")
            .into_history_entry(1, "Proxy");
        entry.request = "GET /me HTTP/1.1\r\nHost: api.shop.test\r\nAuthorization: Bearer jwt_xyz\r\n\r\n".into();
        app.global.history.push(entry);

        let open = history_row_menu(&ctx, &mut app);
        assert!(open.iter().any(|l| l == "Use as session…"), "menu: {open:?}");
        assert!(open.iter().any(|l| l == "Create login macro…"), "menu: {open:?}");

        let row = app.global.history.rows()[0].clone();
        scope_menu_apply(&mut app, &row, "https://api.shop.test", RowAction::UseAsSession);
        let cap = app.project.auth_capture_modal.as_ref().expect("auth capture modal opened");
        assert_eq!(cap.destination, crate::ui_auth_modals::AuthCaptureDestination::PlatformAuth);
        app.project.auth_capture_modal = None;

        scope_menu_apply(&mut app, &row, "https://api.shop.test", RowAction::CreateLoginMacro);
        assert!(app.project.macro_builder_modal.is_some());
    }

    /// A registry too long to list is grouped behind a submenu, so a row's menu cannot grow
    /// taller than the screen it is drawn on.
    #[test]
    fn a_large_registry_is_grouped_behind_one_submenu() {
        let inline_max = crate::ui_tools::MENU_TOOLS_INLINE_MAX;
        assert_table!([inline_max, inline_max + 1], |idx, count| {
            let (ctx, mut app) = history_app();
            app.global.settings.external_tools = (1..=count).map(|n| tool(&format!("Survey {n}"))).collect();
            let open = history_row_menu(&ctx, &mut app);
            let grouped = open.iter().any(|l| l == crate::ui_tools::MENU_TOOLS_SUBMENU);
            let listed = open.iter().filter(|l| l.starts_with("Survey ")).count();
            if count <= inline_max {
                assert!(!grouped, "case #{idx}: {count} programs are listed outright: {open:?}");
                assert_eq!(listed, count, "case #{idx}: all {count} of them: {open:?}");
            } else {
                assert!(grouped, "case #{idx}: {count} programs go behind the submenu: {open:?}");
                assert_eq!(listed, 0, "case #{idx}: and none of them is listed beside it: {open:?}");
            }
        });
    }

    /// Centre of the node labelled `label`, if there is one.
    fn try_find(update: &Option<egui::accesskit::TreeUpdate>, label: &str) -> Option<egui::Pos2> {
        let nodes = &update.as_ref()?.nodes;
        let r = nodes.iter().find(|(_, n)| n.label() == Some(label) || n.value() == Some(label)).and_then(|(_, n)| n.bounds())?;
        Some(egui::pos2(((r.x0 + r.x1) / 2.0) as f32, ((r.y0 + r.y1) / 2.0) as f32))
    }

    /// Put two messages on a captured connection, with the WebSockets view open.
    fn ws_app() -> (egui::Context, App) {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 2; // WebSockets
        app.global.history.push(crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1, tool: "Proxy".into(), method: "GET".into(), host: "shop.test".into(), path: "/socket".into(),
                status: "101 Switching Protocols".into(), length: 0, mime: String::new(),
                url: "http://shop.test/socket".into(), truncated: false, time: 1000, elapsed_ms: 1, graphql: String::new(),
                ..Default::default()
            },
            request: "GET /socket HTTP/1.1\nHost: shop.test\n\n".into(), response: Default::default(),
        });
        for (id, direction, payload) in [
            (1usize, crate::websocket::Direction::ClientToServer, "{\"type\":\"subscribe\"}"),
            (2, crate::websocket::Direction::ServerToClient, "{\"type\":\"data\"}"),
        ] {
            app.global.proxy.ws_messages.lock().unwrap().push(std::sync::Arc::new(crate::websocket::WsMessage {
                id, entry_id: 1, host: "shop.test".into(), path: "/socket".into(), tls: Some(false), direction,
                opcode: crate::websocket::Opcode::Text, frames: 1, compressed: false, truncated: false,
                length: payload.len(), payload: payload.into(), time: 1000 + id as u64, 
            }));
        }
        (ctx, app)
    }

    /// The frame stream needs a place of its own: a sub-tab under Proxy, listing what went
    /// each way with the payload of whichever message is picked.
    #[test]
    fn the_websockets_view_lists_messages_and_shows_the_one_picked() {
        let (ctx, mut app) = ws_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit").nodes;
        let has = |text: &str| nodes.iter().any(|(_, n)| n.label() == Some(text) || n.value() == Some(text));
        assert!(has("WebSockets"), "the sub-tab is there");
        // the table's headings are painted rather than laid out, as the site map's are, so
        // what a reader can be shown to see is the rows: each says which way it went and what
        // kind of frame carried it
        assert!(has("Message #1 To server Text"), "the client's message is listed");
        assert!(has("Message #2 To client Text"), "and so is the server's");

        // picking a message shows its payload
        click(&ctx, &mut app, "Message #2 To client Text");
        assert_eq!(app.ws_sel, Some(2), "clicking a row selects that message");
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit").nodes;
        assert!(
            nodes.iter().any(|(_, n)| n.value().is_some_and(|v| v.contains("\"type\":\"data\""))),
            "and its payload is shown",
        );
    }

    #[test]
    fn the_websockets_table_sorts_newest_first_and_supports_column_sorting() {
        let (ctx, mut app) = ws_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y2 < y1, "newest WebSocket frame (#2) should appear above older frame (#1): y2={y2}, y1={y1}");

        // Clicking '#' reverses to oldest-first.
        click(&ctx, &mut app, "#");
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y1 < y2, "clicking '#' should reverse to oldest-first: y1={y1}, y2={y2}");

        // Clicking 'Length' sorts by payload length (#2 is 15 B, #1 is 20 B) ascending, then descending.
        click(&ctx, &mut app, "Length");
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y2 < y1, "clicking 'Length' should sort ascending (15 B before 20 B): y2={y2}, y1={y1}");

        click(&ctx, &mut app, "Length");
        let update = frame(&ctx, &mut app, vec![]);
        let y1 = find(&update, "Message #1 To server Text").y;
        let y2 = find(&update, "Message #2 To client Text").y;
        assert!(y1 < y2, "clicking 'Length' again should sort descending (20 B before 15 B): y1={y1}, y2={y2}");
    }

    #[test]
    fn send_ws_to_replay_preserves_scheme_and_non_default_port() {
        let (_ctx, mut app) = intercept_app();
        crate::actions::send_ws_to_replay(&mut app, "127.0.0.1:3001", "/socket.io/?EIO=4", "42[\"hi\"]", false, Some(false));
        assert_eq!(app.ws_rep_url, "ws://127.0.0.1:3001/socket.io/?EIO=4");
        assert!(app.rep_ws_mode);
        assert_eq!(app.global.tab, crate::state::Tab::Repeater);

        crate::actions::send_ws_to_replay(&mut app, "example.com:8443", "/ws", "hello", false, Some(true));
        assert_eq!(app.ws_rep_url, "wss://example.com:8443/ws");
    }

    /// A composer is only useful while there is something to send on. With a connection open
    /// it sends what was typed; with none it says so rather than pretending.
    #[test]
    fn the_composer_sends_on_a_live_connection_and_is_disabled_without_one() {
        let (ctx, mut app) = ws_app();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit").nodes;
        let send = nodes
            .iter()
            .find(|(_, n)| n.label() == Some("Send"))
            .expect("the composer has a Send");
        assert!(send.1.is_disabled(), "with nothing open there is nothing to send on");

        // a connection opens
        let (tx, rx) = std::sync::mpsc::channel();
        app.global.proxy.ws_live.lock().unwrap().push(crate::websocket::LiveLink {
            link_id: crate::websocket::next_link_id(), entry_id: 1, host: "shop.test".into(), path: "/socket".into(), opened: 1000, send: tx,
        });
        app.ws_compose = "{\"type\":\"ping\"}".into();
        click(&ctx, &mut app, "Send");

        let sent = rx.try_recv().expect("the connection was given a frame");
        let (parsed, _) = crate::websocket::next_frame(&sent).expect("it is a frame").expect("whole");
        assert_eq!(parsed.payload, b"{\"type\":\"ping\"}".to_vec(), "with what was typed in it");
        assert_eq!(parsed.opcode, crate::websocket::Opcode::Text);
        assert!(sent[1] & 0x80 != 0, "and masked, as anything a client sends must be");
        assert!(app.ws_compose.is_empty(), "the box is cleared once it has gone");
    }

    /// Binary mode takes hex. Text that is not hex would be silently thrown away by the
    /// decoder and sent as an empty frame, which looks like the message went.
    #[test]
    fn the_composer_will_not_send_text_that_is_not_hex_as_binary() {
        let (ctx, mut app) = ws_app();
        let (tx, rx) = std::sync::mpsc::channel();
        app.global.proxy.ws_live.lock().unwrap().push(crate::websocket::LiveLink {
            link_id: crate::websocket::next_link_id(), entry_id: 1, host: "shop.test".into(), path: "/socket".into(), opened: 1000, send: tx,
        });
        app.ws_compose_binary = true;
        app.ws_compose = "hello".into();
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let send = update.as_ref().expect("accesskit").nodes.iter().find(|(_, n)| n.label() == Some("Send")).expect("a Send");
        assert!(send.1.is_disabled(), "\"hello\" is not hex, so there is nothing to send");
        assert!(rx.try_recv().is_err(), "and nothing went");

        app.ws_compose = "48 65 6c 6c 6f".into();
        click(&ctx, &mut app, "Send");
        let sent = rx.try_recv().expect("hex does go");
        let (parsed, _) = crate::websocket::next_frame(&sent).expect("a frame").expect("whole");
        assert_eq!(parsed.payload, b"Hello".to_vec());
        assert_eq!(parsed.opcode, crate::websocket::Opcode::Binary);
    }

    /// The other sub-tabs still answer to their names after one was added before them.
    #[test]
    fn the_proxy_sub_tabs_still_reach_what_they_name() {
        let (ctx, mut app) = intercept_app();
        for (label, want) in [("HTTP history", 1u8), ("WebSockets", 2), ("Match and replace", 3), ("Proxy settings", 4), ("Intercept", 0)] {
            frame(&ctx, &mut app, vec![]);
            click(&ctx, &mut app, label);
            assert_eq!(app.proxy_sub, want, "{label}");
        }
    }

    /// Every GraphQL request is the same method on the same path. The Operation column is what
    /// tells them apart, so it has to be in the header and has to sort like the rest.
    #[test]
    fn the_history_table_sorts_by_operation() {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1; // HTTP history
        for (id, op) in [(1, "query Me"), (2, "mutation SignIn")] {
            app.global.history.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id, tool: "Proxy".into(), method: "POST".into(), url: "http://shop.test/graphql".into(),
                    host: "shop.test".into(), path: "/graphql".into(), status: "200 OK".into(), length: 0,
                    mime: "application/json".into(),
                    truncated: false, time: id as u64 * 1000, elapsed_ms: 0, graphql: op.into(),
                    ..Default::default()
                }, request: Default::default(), response: Default::default(),
            });
        }
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, vec![]);

        click(&ctx, &mut app, "Operation");
        assert_eq!(
            (app.history_filter.sort_column, app.history_filter.sort_ascending),
            (Some(crate::history::HistorySortColumn::Operation), true),
        );
    }

    #[test]
    fn ribbon_and_sortable_headers() {
        let (ctx, mut app) = intercept_app();
        app.proxy_sub = 1; // HTTP history
        for (id, path, status, length) in [(1, "/a", "404 Not Found", 30), (2, "/logo.png", "200 OK", 500), (3, "/b", "200 OK", 10)] {
            let (host, path) = ("shop.test".to_string(), path.to_string());
            app.global.history.push(crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id, tool: "Proxy".into(), method: "GET".into(), url: format!("http://{host}{path}"), host, path, status: status.into(), length,
                    mime: "HTML".into(), truncated: false, time: id as u64 * 1000, elapsed_ms: 0, graphql: String::new(), ..Default::default()
                }, request: Default::default(), response: Default::default(),
            });
        }
        frame(&ctx, &mut app, vec![]);
        assert!(app.history_filter.hide_static_assets, "Hide static is enabled by default");
        assert!(app.history_filter.hide_browser_noise, "Hide noise is enabled by default");
        assert!(try_find(&frame(&ctx, &mut app, vec![]), "Showing 2 of 3 requests").is_some());
        // header clicks: Length ascending, then descending
        click(&ctx, &mut app, "Length");
        assert_eq!((app.history_filter.sort_column, app.history_filter.sort_ascending), (Some(crate::history::HistorySortColumn::Length), true));
        click(&ctx, &mut app, "Length");
        assert!(!app.history_filter.sort_ascending);
        let ids: Vec<usize> = app.global.history.entries().iter().map(|e| e.id).collect();
        assert_eq!(ids, [1, 2, 3], "sorting the table never reorders the recorded history");
        // open Filter popover: toggle Hide static assets off to reveal static asset, then hide 4xx
        click(&ctx, &mut app, "Filter (2)");
        click(&ctx, &mut app, "Hide static assets");
        assert!(!app.history_filter.hide_static_assets);
        assert!(try_find(&frame(&ctx, &mut app, vec![]), "Showing 3 of 3 requests").is_some());
        click(&ctx, &mut app, "4xx");
        assert!(!app.history_filter.show_4xx);
        assert!(try_find(&frame(&ctx, &mut app, vec![]), "Showing 2 of 3 requests").is_some());
        click(&ctx, &mut app, "Reset");
        assert!(app.history_filter.is_default_filter());
        assert_eq!(app.history_filter.sort_column, Some(crate::history::HistorySortColumn::Length), "Reset keeps the sort");
    }

    /// The Intercept toolbar's controls are one toolbar height and share a centreline, so the
    /// buttons and the checkbox line up along the top and the bottom alike.
    #[test]
    fn the_intercept_toolbar_controls_share_one_height_and_centreline() {
        let (ctx, mut app) = intercept_app();
        let _rx = hold(&app, "/cart");
        frame(&ctx, &mut app, vec![]);
        let update = frame(&ctx, &mut app, vec![]);
        let nodes = &update.as_ref().expect("accesskit output").nodes;
        let rect = |label: &str| {
            let r = nodes.iter().find(|(_, n)| n.label() == Some(label)).and_then(|(_, n)| n.bounds())
                .unwrap_or_else(|| panic!("no widget labelled {label:?}"));
            egui::Rect::from_min_max(egui::pos2(r.x0 as f32, r.y0 as f32), egui::pos2(r.x1 as f32, r.y1 as f32))
        };
        let first = rect("Intercept on");
        for label in ["Intercept on", "Forward", "Forward + resp", "Drop", "Inspector"] {
            let r = rect(label);
            assert!((r.height() - theme::TOOLBAR_H).abs() < 0.5, "{label:?} is one toolbar height: {:.1}", r.height());
            assert!((r.center().y - first.center().y).abs() < 0.5, "{label:?} shares the row's centreline");
        }
        let hold_first = rect("Requests");
        for label in ["Requests", "Responses", "Only in scope"] {
            let r = rect(label);
            assert!((r.center().y - hold_first.center().y).abs() < 0.5, "{label:?} shares the hold row's centreline");
        }
    }

    #[test]
    fn startup_listener_falls_back_when_default_port_is_busy_unless_pinned() {
        // Avoid ephemeral ports near u16::MAX where checked_add(1..=16) cannot advance.
        let mut guards = Vec::new();
        let (blocker, busy_port) = loop {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            let p = l.local_addr().expect("local addr").port();
            if p < 65500 {
                break (l, p);
            }
            guards.push(l);
        };
        drop(guards);

        // Explicit --port is respected and fails without silently switching ports.
        let mut pinned = crate::test_utils::MockAppBuilder::new().build();
        pinned.global.proxy_host = "127.0.0.1".into();
        pinned.global.proxy_port = busy_port.to_string();
        pinned.global.cli_proxy_port = Some(busy_port.to_string());
        assert!(!start_listener_at_startup(&mut pinned));
        assert_eq!(pinned.global.proxy_port, busy_port.to_string());

        // Without an explicit --port, startup falls back to a nearby free port, notifies,
        // and keeps the fallback session-only (cli_proxy_port set so settings.json stays intact).
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        app.global.proxy_host = "127.0.0.1".into();
        app.global.proxy_port = busy_port.to_string();
        app.global.cli_proxy_port = None;
        assert!(start_listener_at_startup(&mut app));
        assert_ne!(app.global.proxy_port, busy_port.to_string());
        assert_eq!(app.global.cli_proxy_port.as_deref(), Some(app.global.proxy_port.as_str()));
        assert!(app.global.proxy_msg.contains(&busy_port.to_string()));
        assert!(app.global.pending_toasts.iter().any(|(k, _)| *k == theme::NoticeKind::Warning));
        app.global.proxy.stop.store(true, Ordering::SeqCst);
        drop(blocker);
    }

    #[test]
    fn scope_menu_apply_marks_config_dirty() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let row = crate::http::EntryRow {
            id: 1,
            tool: "Proxy".into(),
            method: "GET".into(),
            url: "https://example.com/api".into(),
            host: "example.com".into(),
            path: "/api".into(),
            status: "200 OK".into(),
            ..Default::default()
        };
        let rev_before = app.global.config_rev;
        scope_menu_apply(&mut app, &row, "https://example.com", RowAction::AddToScope);
        assert_ne!(app.global.config_rev, rev_before, "AddToScope must mark config dirty");

        let rev_before = app.global.config_rev;
        scope_menu_apply(&mut app, &row, "https://example.com", RowAction::RemoveFromScope);
        assert_ne!(app.global.config_rev, rev_before, "RemoveFromScope must mark config dirty");
    }

    #[test]
    fn start_listener_allocates_fresh_running_and_stop_atomics() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let old_running = app.global.proxy.running.clone();
        let old_stop = app.global.proxy.stop.clone();
        app.global.proxy_host = "127.0.0.1".into();
        app.global.proxy_port = "0".into();
        let _ = start_listener(&mut app);
        assert!(old_stop.load(Ordering::SeqCst), "previous listener stop flag must be raised");
        assert!(!std::sync::Arc::ptr_eq(&old_running, &app.global.proxy.running));
        assert!(!std::sync::Arc::ptr_eq(&old_stop, &app.global.proxy.stop));
        app.global.proxy.stop.store(true, Ordering::SeqCst);
        let _ = old_running;
    }

}
