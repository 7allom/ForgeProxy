use super::*;

/// Settings > Proxy > Storage and limits: the budget a long engagement runs within.
pub(super) fn storage_limits(app: &mut App, ui: &mut Ui, p: &Palette) {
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
pub(super) fn browser_profile(app: &mut App, ui: &mut Ui, p: &Palette) {
    let s = &mut app.settings;
    let field_w = (ui.available_width() - 250.0).clamp(140.0, 320.0);
    egui::Grid::new("browser_profile").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        theme::grid_label(ui, p, "Browser:");
        ui.horizontal_wrapped(|ui| {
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
        ui.horizontal_wrapped(|ui| {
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
        ui.horizontal_wrapped(|ui| {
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
pub(super) fn external_tools(app: &mut App, ui: &mut Ui, p: &Palette) {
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
pub(super) fn hotkeys_editor(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut capturing: Option<String> = app.hotkey_capturing.clone();
    let note_id = egui::Id::new("hotkey_note");
    let mut note: String = ui.data(|d| d.get_temp(note_id)).unwrap_or_default();

    if ui.ctx().wants_keyboard_input() {
        capturing = None;
    }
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
            let mut reset_clicked = false;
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
                    reset_clicked = true;
                }
            }
            row.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::Button, true, listening, format!("{} ({shown})", meta.label))
            });
            if !reset_clicked && row.clicked() {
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
        if capturing.as_deref() == Some(id.as_str()) {
            capturing = None;
        }
    }
    app.hotkey_capturing = capturing;
    ui.data_mut(|d| d.insert_temp(note_id, note));
}

/// Root CA: status, export (certificate only) and regenerate, under the listener table.
pub(super) fn ca_controls(app: &mut App, ui: &mut Ui, p: &Palette) {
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
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "Phone / device download page: http://forgeproxy/ (via proxy) or http://{}:{}/",
                        app.proxy_host.trim(),
                        app.proxy_port.trim()
                    ))
                    .size(theme::FONT_CAPTION)
                    .color(p.disabled),
                )
                .wrap(),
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
        let w = (ui.available_width() - 280.0).clamp(120.0, 260.0);
        ui.add(egui::TextEdit::singleline(&mut app.ca_export_dir).desired_width(w));
        if theme::plain_button(ui, p, "Browse…", true)
            .on_hover_text("Choose folder for exported CA certificate")
            .clicked()
        {
            if let Some(dir) = rfd::FileDialog::new()
                .set_title("Choose CA export folder")
                .pick_folder()
            {
                app.ca_export_dir = dir.to_string_lossy().into_owned();
            }
        }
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


