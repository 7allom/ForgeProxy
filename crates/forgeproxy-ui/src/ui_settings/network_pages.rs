use super::*;

pub(super) fn proxy_listeners(app: &mut App, ui: &mut Ui, p: &Palette) {
    let edit_id = egui::Id::new("listener_edit");
    let mut editing: bool = ui.data(|d| d.get_temp(edit_id)).unwrap_or(false);
    let running = app.proxy.running.load(Ordering::SeqCst);
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, if editing { "Done" } else { "Edit" }, true).clicked() {
                editing = !editing;
            }
            if theme::side_button(ui, p, if running { "Stop" } else { "Start" }, true).clicked() {
                if running {
                    app.proxy.stop.store(true, Ordering::SeqCst);
                    app.proxy.running.store(false, Ordering::SeqCst);
                } else {
                    ui_proxy::start_listener(app);
                }
            }
        });
        // (minimum width, share of the spare width) for Running, Interface, Mode, Status
        const COLS: [(f32, f32); 4] = [(70.0, 0.0), (150.0, 0.55), (86.0, 0.0), (96.0, 0.45)];
        theme::fitted_table(ui, p, "listener_table", 22.0 + theme::WIDGET_ROW_HEIGHT + 2.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("Running", w[0]), ("Interface", w[1]), ("Mode", w[2]), ("Status", w[3])]);
            let (_, cells) = theme::table_row_cells(ui, p, "proxy_listener_row", w, theme::WIDGET_ROW_HEIGHT, false, false, None);
            let mut on = running;
            let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt("proxy_listener_cb").max_rect(cells[0]));
            cb_ui.spacing_mut().interact_size.y = 18.0;
            if cb_ui.centered_and_justified(|ui| ui.checkbox(&mut on, "")).inner.changed() {
                if on {
                    ui_proxy::start_listener(app);
                } else {
                    app.proxy.stop.store(true, Ordering::SeqCst);
                    app.proxy.running.store(false, Ordering::SeqCst);
                }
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
    let selected_running = sel
        .and_then(|i| app.settings.extra_listeners.get(i))
        .is_some_and(|cfg| {
            app.extra_listeners
                .iter()
                .find(|r| r.id == cfg.id)
                .is_some_and(|r| r.running.load(Ordering::SeqCst))
        });
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                let next_id = app.settings.extra_listeners.iter().map(|l| l.id).max().unwrap_or(0) + 1;
                let primary_port = app.proxy_port.trim().parse::<u16>().unwrap_or(crate::rules::PROXY_PORT);
                let max_port = app
                    .settings
                    .extra_listeners
                    .iter()
                    .map(|l| l.port)
                    .max()
                    .unwrap_or(primary_port)
                    .max(primary_port);
                let next_port = if max_port < u16::MAX { max_port + 1 } else { max_port };
                app.settings.extra_listeners.push(crate::proxy::ListenerConfig { id: next_id, port: next_port, ..Default::default() });
                sel = Some(app.settings.extra_listeners.len() - 1);
            }
            if theme::side_button(ui, p, if selected_running { "Stop" } else { "Start" }, sel.is_some()).clicked() {
                if let Some(i) = sel {
                    toggle_action = Some((i, !selected_running));
                }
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
                    let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("extra_l_cb", cfg.id)).max_rect(cells[0]));
                    cb_ui.spacing_mut().interact_size.y = 18.0;
                    let cb_resp = cb_ui.centered_and_justified(|ui| ui.checkbox(&mut on, "")).inner;
                    if cb_resp.changed() {
                        sel = Some(i);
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
                    if !cb_resp.clicked() && row.clicked() {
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
            egui::Grid::new(("extra_listener_edit", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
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
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(extra_sel_id, i),
        None => {
            d.remove_temp::<usize>(extra_sel_id);
        }
    });

    ui.add_space(10.0);
    ca_controls(app, ui, p);
}

/// Upstream proxy: on/off, HTTP CONNECT or SOCKS5, host, port, optional credentials, and
/// per-host routing rules evaluated before the default proxy.
pub(super) fn upstream_proxy(app: &mut App, ui: &mut Ui, p: &Palette) {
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
        egui::Grid::new(("upstream_rule_edit", i)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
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
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(sel_id, i),
        None => {
            d.remove_temp::<usize>(sel_id);
        }
    });
}

/// Project-scoped cookie jar and automatic session-handling rules.
pub(super) fn session_handling(app: &mut App, ui: &mut Ui, p: &Palette) {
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
        let old_len = mgr.rules.len();
        mgr.rules.remove(i);
        ui.data_mut(|d| {
            for k in i..old_len {
                d.remove_temp::<(String, String)>(egui::Id::new(("sess_rule_codes_draft", k)));
            }
        });
    }
}

/// Recorded login macros with response extractors (regex, header, JSON pointer).
pub(super) fn login_macros(app: &mut App, ui: &mut Ui, p: &Palette) {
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
                let removed_idx = app.sess_macro_sel;
                let max_steps = mgr.macros.iter().map(|m| m.steps.len()).max().unwrap_or(0);
                let old_macros = mgr.macros.len();
                mgr.macros.remove(removed_idx);
                ui.data_mut(|d| {
                    for mi in removed_idx..old_macros {
                        for si in 0..max_steps {
                            d.remove_temp::<(String, String)>(egui::Id::new(("macro_step_hdr_draft", mi, si)));
                        }
                    }
                });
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
                let old_len = m.steps.len();
                m.steps.remove(si);
                ui.data_mut(|d| {
                    for k in si..old_len {
                        d.remove_temp::<(String, String)>(egui::Id::new(("macro_step_hdr_draft", app.sess_macro_sel, k)));
                    }
                });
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
pub(super) fn user_identities(app: &mut App, ui: &mut Ui, p: &Palette) {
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
pub(super) fn platform_auth(app: &mut App, ui: &mut Ui, p: &Palette) {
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
                for (i, r) in rules.iter_mut().enumerate() {
                    let is_sel = sel == Some(i);
                    let fg = if is_sel { p.selection_text } else { p.text };
                    let ident = match r.scheme {
                        AuthScheme::Bearer => if r.token.trim().is_empty() { "(unset)".into() } else { "Bearer token".into() },
                        AuthScheme::Ntlm if !r.domain.trim().is_empty() => format!("{}\\{}", r.domain.trim(), r.username),
                        _ => r.username.clone(),
                    };
                    let (row, cells) = theme::table_row_cells(ui, p, ("pa_row", i), w, theme::WIDGET_ROW_HEIGHT, is_sel, i % 2 == 1, None);
                    let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("pa_cb", i)).max_rect(cells[0]));
                    cb_ui.spacing_mut().interact_size.y = 18.0;
                    let cb_resp = cb_ui.centered_and_justified(|ui| ui.checkbox(&mut r.enabled, "")).inner;
                    theme::cell_text(ui, cells[1], &r.host, fg);
                    theme::cell_text(ui, cells[2], r.scheme.label(), fg);
                    theme::cell_text(ui, cells[3], &ident, fg);
                    if !cb_resp.clicked() && row.clicked() {
                        sel = Some(i);
                    }
                }
            });
        });
    });
    if let Some(i) = sel.filter(|&i| i < rules.len()) {
        let r = &mut rules[i];
        ui.add_space(6.0);
        egui::Grid::new(("platform_auth_edit", i)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Enabled:");
            ui.checkbox(&mut r.enabled, "");
            ui.end_row();
            theme::grid_label(ui, p, "Destination host:");
            ui.add(egui::TextEdit::singleline(&mut r.host).desired_width(220.0).hint_text("api.internal, *.corp.local, or *"));
            ui.end_row();
            theme::grid_label(ui, p, "Scheme:");
            egui::ComboBox::from_id_salt(("platform_auth_scheme", i))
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
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(sel_id, i),
        None => {
            d.remove_temp::<usize>(sel_id);
        }
    });
}

/// Settings > Network > TLS / Protocols > Client TLS certificates: per-host PEM mTLS credentials.
pub(super) fn client_certs(app: &mut App, ui: &mut Ui, p: &Palette) {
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
                for (i, c) in certs.iter_mut().enumerate() {
                    let is_sel = sel == Some(i);
                    let fg = if is_sel { p.selection_text } else { p.text };
                    let (row, cells) = theme::table_row_cells(ui, p, ("cc_row", i), w, theme::WIDGET_ROW_HEIGHT, is_sel, i % 2 == 1, None);
                    let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("cc_cb", i)).max_rect(cells[0]));
                    cb_ui.spacing_mut().interact_size.y = 18.0;
                    let cb_resp = cb_ui.centered_and_justified(|ui| ui.checkbox(&mut c.enabled, "")).inner;
                    theme::cell_text(ui, cells[1], &c.host, fg);
                    theme::cell_text(ui, cells[2], &c.cert_path, fg);
                    if !cb_resp.clicked() && row.clicked() {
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
        egui::Grid::new(("client_cert_edit", i)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Enabled:");
            ui.checkbox(&mut c.enabled, "");
            ui.end_row();
            theme::grid_label(ui, p, "Destination host:");
            ui.add(egui::TextEdit::singleline(&mut c.host).desired_width(path_w).hint_text("mtls.internal, *.corp.local, or *"));
            ui.end_row();
            theme::grid_label(ui, p, "Certificate (PEM):");
            ui.horizontal_wrapped(|ui| {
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
            ui.horizontal_wrapped(|ui| {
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
            ui.horizontal_wrapped(|ui| {
                if theme::compact_button(ui, p, "Re-check", true).clicked() {
                    ui.ctx().data_mut(|d| d.remove::<(String, String, Result<String, String>)>(cache_id));
                }
                match &result {
                    Ok(msg) => { ui.add(egui::Label::new(RichText::new(msg).size(theme::FONT_CAPTION).color(p.success)).wrap()); }
                    Err(e) => { ui.add(egui::Label::new(RichText::new(e).size(theme::FONT_CAPTION).color(p.error)).wrap()); }
                }
            });
        }
    }
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(sel_id, i),
        None => {
            d.remove_temp::<usize>(sel_id);
        }
    });
}

/// Skipped file extensions: list + inline add input.
pub(super) fn skip_extensions(app: &mut App, ui: &mut Ui, p: &Palette) {
    let n = app.skip_extensions.len();
    let mut sel = app.skip_extensions_sel.filter(|&i| i < n);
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
                    sel = None;
                }
            }
            if theme::side_button(ui, p, "Defaults", app.skip_extensions != crate::rules::default_skip_extensions())
                .on_hover_text("Restore the default list").clicked() {
                app.skip_extensions = crate::rules::default_skip_extensions();
                app.skip_extensions_sel = None;
                sel = None;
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
pub(super) fn tls_passthrough(app: &mut App, ui: &mut Ui, p: &Palette) {
    let n = app.tls_passthrough.len();
    let mut sel = app.tls_passthrough_sel.filter(|&i| i < n);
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
                    sel = None;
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
