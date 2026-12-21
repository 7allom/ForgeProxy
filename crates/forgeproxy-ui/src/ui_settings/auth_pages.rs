use super::*;

/// Settings > Authentication > Scanner form login: username & password for the authenticated crawl.
pub(super) fn scanner_form_login(app: &mut App, ui: &mut Ui, p: &Palette) {
    egui::Grid::new("settings_scan_login").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        theme::grid_label(ui, p, "Username:");
        ui.add(egui::TextEdit::singleline(&mut app.scan_login_user).desired_width(240.0).hint_text("account the crawler logs in as"));
        ui.end_row();
        theme::grid_label(ui, p, "Password:");
        ui.add(egui::TextEdit::singleline(&mut app.scan_login_password).password(true).desired_width(240.0));
        ui.end_row();
        theme::grid_label(ui, p, "Login URL:");
        ui.add(
            egui::TextEdit::singleline(&mut app.scan_login_url)
                .desired_width(280.0)
                .hint_text("optional (e.g. https://target/login; else first form found)"),
        );
        ui.end_row();
        theme::grid_label(ui, p, "Logged-in indicator:");
        ui.add(
            egui::TextEdit::singleline(&mut app.scan_login_in_indicator)
                .desired_width(240.0)
                .hint_text("optional text expected after login (e.g. Sign out)"),
        );
        ui.end_row();
        theme::grid_label(ui, p, "Logged-out indicator:");
        ui.add(
            egui::TextEdit::singleline(&mut app.scan_login_out_indicator)
                .desired_width(240.0)
                .hint_text("optional text that triggers re-login (e.g. Session expired)"),
        );
        ui.end_row();
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        let login_url_low = app.scan_login_url.trim().to_ascii_lowercase();
        let has_full_login_url = login_url_low.starts_with("http://") || login_url_low.starts_with("https://");
        if !has_full_login_url {
            ui.label(RichText::new("Test URL:").size(theme::FONT_CAPTION).color(p.disabled));
            ui.add(
                egui::TextEdit::singleline(&mut app.scan_login_test_url)
                    .desired_width(240.0)
                    .hint_text("https://target/login"),
            );
        }
        let creds_ready = !app.scan_login_user.trim().is_empty() && !app.scan_login_password.trim().is_empty();
        let url_ready = has_full_login_url || !app.scan_login_test_url.trim().is_empty();
        let can_test = !app.scan_login_test_running && creds_ready && url_ready;
        if theme::plain_button(ui, p, if app.scan_login_test_running { "Testing..." } else { "Test login" }, can_test).clicked() {
            let url = if has_full_login_url {
                app.scan_login_url.trim().to_string()
            } else {
                app.scan_login_test_url.clone()
            };
            crate::actions::test_scanner_login(app, url);
        }
    });
    if !app.scan_login_test_msg.is_empty() {
        ui.add_space(2.0);
        ui.label(RichText::new(&app.scan_login_test_msg).size(theme::FONT_CAPTION).color(p.disabled));
    }
    ui.add_space(2.0);
    ui.label(RichText::new("Leave username and password blank to crawl without logging in.").size(theme::FONT_CAPTION).color(p.disabled));
}

/// Project-scoped cookie jar and automatic session-handling rules.
pub(super) fn session_handling(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut rerun_macro: Option<crate::session::LoginMacro> = None;
    let mut open_browser_signin = false;
    let has_target_scope = app
        .project
        .target_scope
        .include
        .iter()
        .any(|r| r.enabled && (!r.prefix.trim().is_empty() || (app.project.target_scope.advanced && r.has_parts())));
    {
        let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
        let macro_names: Vec<String> = mgr.macros.iter().map(|m| m.name.clone()).collect();
    ui.horizontal_wrapped(|ui| {
        ui.label(bold(format!("Cookie jar ({} cookies)", mgr.cookie_jar.entries.len()), theme::FONT_UI).color(p.strong));
        if theme::plain_button(ui, p, "Clear jar", !mgr.cookie_jar.entries.is_empty()).clicked() {
            mgr.cookie_jar.clear();
        }
        if theme::plain_button(ui, p, "Sign in with Browser...", app.project.browser_signin_handle.is_none()).clicked() {
            open_browser_signin = true;
        }
        if mgr.proxy_sync.enabled {
            let scoped = !mgr.proxy_sync.host_pattern.trim().is_empty() || has_target_scope;
            let (label, color) = if scoped {
                ("Proxy sync active", p.success)
            } else {
                ("Proxy sync waiting for scope", p.medium)
            };
            theme::status_pill(ui, p, label, color);
        }
    });
    ui.add_space(6.0);
    ui.push_id("proxy_sync_section", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut mgr.proxy_sync.enabled, "Sync session from live Proxy traffic");
            if mgr.proxy_sync.enabled {
                let host_set = !mgr.proxy_sync.host_pattern.trim().is_empty();
                let (label, color) = if host_set {
                    ("Host pattern", p.success)
                } else if has_target_scope {
                    ("Target scope", p.success)
                } else {
                    ("Needs scope or host", p.medium)
                };
                theme::status_pill(ui, p, label, color);
            }
        });
        if mgr.proxy_sync.enabled {
            ui.add_space(4.0);
            theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new("proxy_sync_cfg_grid").num_columns(2).spacing([10.0, 5.0]).show(ui, |ui| {
                    theme::grid_label(ui, p, "Host filter:");
                    ui.add(
                        egui::TextEdit::singleline(&mut mgr.proxy_sync.host_pattern)
                            .id_salt("proxy_sync_host_pattern")
                            .desired_width(280.0)
                            .hint_text("optional (defaults to Target scope; e.g. api.example.com)"),
                    );
                    ui.end_row();
                    theme::grid_label(ui, p, "Cookies:");
                    ui.checkbox(&mut mgr.proxy_sync.sync_cookies, "Ingest response Set-Cookie into Cookie jar");
                    ui.end_row();
                    theme::grid_label(ui, p, "Bearer var:");
                    ui.add(
                        egui::TextEdit::singleline(&mut mgr.proxy_sync.bearer_var)
                            .id_salt("proxy_sync_bearer_var")
                            .desired_width(200.0)
                            .hint_text("optional var name (e.g. access_token)"),
                    );
                    ui.end_row();
                    theme::grid_label(ui, p, "Token header / var:");
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut mgr.proxy_sync.token_header)
                                .id_salt("proxy_sync_token_header")
                                .desired_width(140.0)
                                .hint_text("X-CSRF-Token"),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut mgr.proxy_sync.token_var)
                                .id_salt("proxy_sync_token_var")
                                .desired_width(130.0)
                                .hint_text("csrf_token"),
                        );
                    });
                    ui.end_row();
                });
            });
        }
    });
    if !mgr.cookie_jar.entries.is_empty() {
        ui.add_space(4.0);
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let entries = &mgr.cookie_jar.entries;
            let render_cookies = |ui: &mut Ui| {
                for c in entries {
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
            };
            if entries.len() > 6 {
                egui::ScrollArea::vertical().id_salt("settings_cookie_jar").max_height(110.0).auto_shrink([false, true]).show(ui, render_cookies);
            } else {
                render_cookies(ui);
            }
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
        let mut pairs: Vec<(String, String)> = mgr.vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let first_macro = mgr.macros.first().cloned();
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let mut render_vars = |ui: &mut Ui| {
                for (k, v) in &pairs {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{{{{{k}}}}} = {}",
                                if v.len() > 36 { format!("{}...", &v[..v.floor_char_boundary(36)]) } else { v.clone() },
                            ))
                            .size(theme::FONT_CAPTION)
                            .monospace()
                            .color(p.text),
                        );
                        if let Some(exp) = crate::codec::jwt_expiry_now(v) {
                            let col = jwt_expiry_color(p, exp.state);
                            theme::status_pill(ui, p, &exp.label, col);
                            if !matches!(exp.state, crate::codec::JwtExpiryState::Valid { .. }) {
                                if let Some(m) = &first_macro {
                                    if theme::compact_button(ui, p, "Re-run macro", !app.project.sess_macro_running).clicked() {
                                        rerun_macro = Some(m.clone());
                                    }
                                }
                            }
                        }
                    });
                }
            };
            if pairs.len() > 6 {
                egui::ScrollArea::vertical().id_salt("settings_extracted_vars").max_height(110.0).auto_shrink([false, true]).show(ui, render_vars);
            } else {
                render_vars(ui);
            }
        });
    }
    ui.add_space(8.0);
    ui.label(bold("Session rules", theme::FONT_UI).color(p.strong));
    ui.add_space(4.0);
    let sel_id = egui::Id::new("session_rule_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(sel_id));
    sel = sel.filter(|&i| i < mgr.rules.len());
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                let n = mgr.rules.len() + 1;
                mgr.rules.push(crate::session::SessionRule { name: format!("Rule {n}"), ..Default::default() });
                sel = Some(mgr.rules.len() - 1);
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    let old_len = mgr.rules.len();
                    mgr.rules.remove(i);
                    ui.data_mut(|d| {
                        for k in i..old_len {
                            d.remove_temp::<(String, String)>(egui::Id::new(("sess_rule_codes_draft", k)));
                        }
                    });
                    sel = None;
                }
            }
            if theme::side_button(ui, p, "Up", sel.is_some_and(|i| i > 0)).clicked() {
                if let Some(i) = sel {
                    mgr.rules.swap(i, i - 1);
                    sel = Some(i - 1);
                }
            }
            if theme::side_button(ui, p, "Down", sel.is_some_and(|i| i + 1 < mgr.rules.len())).clicked() {
                if let Some(i) = sel {
                    mgr.rules.swap(i, i + 1);
                    sel = Some(i + 1);
                }
            }
        });
        const COLS: [(f32, f32); 4] = [(44.0, 0.0), (140.0, 0.4), (110.0, 0.3), (110.0, 0.3)];
        theme::fitted_table(ui, p, "session_rules_table", 128.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("On", w[0]), ("Name", w[1]), ("Host", w[2]), ("Macro", w[3])]);
            let rules_len = mgr.rules.len();
            let mut render_rows = |ui: &mut Ui| {
                if mgr.rules.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No session rules configured.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, rule) in mgr.rules.iter_mut().enumerate() {
                    let is_sel = sel == Some(i);
                    let fg = if is_sel { p.selection_text } else { p.text };
                    let (row, cells) = theme::table_row_cells(ui, p, ("sr_row", i), w, theme::WIDGET_ROW_HEIGHT, is_sel, i % 2 == 1, None);
                    let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("sr_cb", i)).max_rect(cells[0]));
                    cb_ui.spacing_mut().interact_size.y = 18.0;
                    let cb_resp = cb_ui.centered_and_justified(|ui| ui.checkbox(&mut rule.enabled, "")).inner;
                    theme::cell_text(ui, cells[1], &rule.name, fg);
                    theme::cell_text(ui, cells[2], if rule.host_pattern.is_empty() { "*" } else { &rule.host_pattern }, fg);
                    theme::cell_text(ui, cells[3], if rule.macro_name.is_empty() { "—" } else { &rule.macro_name }, fg);
                    if !cb_resp.clicked() && row.clicked() {
                        sel = Some(i);
                    }
                }
            };
            if rules_len > 4 {
                egui::ScrollArea::vertical().id_salt("session_rules_rows").max_height(104.0).min_scrolled_height(104.0).auto_shrink([false, false]).show(ui, render_rows);
            } else {
                render_rows(ui);
            }
        });
    });
    if let Some(idx) = sel.filter(|&i| i < mgr.rules.len()) {
        let rule = &mut mgr.rules[idx];
        ui.add_space(6.0);
        egui::Grid::new(("session_rule_edit", idx)).num_columns(2).spacing([10.0, 5.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Name:");
            ui.add(egui::TextEdit::singleline(&mut rule.name).desired_width(200.0).hint_text("Rule name"));
            ui.end_row();
            theme::grid_label(ui, p, "Host / Macro:");
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut rule.host_pattern).desired_width(140.0).hint_text("* or *.host"));
                egui::ComboBox::from_id_salt(("sess_rule_macro", idx))
                    .selected_text(if rule.macro_name.is_empty() { "No macro" } else { &rule.macro_name })
                    .width(140.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut rule.macro_name, String::new(), "No macro");
                        for mn in &macro_names {
                            ui.selectable_value(&mut rule.macro_name, mn.clone(), mn);
                        }
                    });
            });
            ui.end_row();
            theme::grid_label(ui, p, "Scope:");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut rule.use_cookie_jar, "Cookie jar");
                ui.checkbox(&mut rule.apply_scanner, "Scanner");
                ui.checkbox(&mut rule.apply_repeater, "Repeater");
                ui.checkbox(&mut rule.apply_intruder, "Intruder");
            });
            ui.end_row();
            theme::grid_label(ui, p, "Invalid triggers:");
            ui.horizontal_wrapped(|ui| {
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
                ui.add(egui::TextEdit::singleline(&mut rule.invalid_location_contains).desired_width(110.0).hint_text("Location: /login"));
                ui.add(egui::TextEdit::singleline(&mut rule.invalid_body_contains).desired_width(110.0).hint_text("Body: Sign in"));
            });
            ui.end_row();
            theme::grid_label(ui, p, "Inject headers:");
            ui.vertical(|ui| {
                let mut rem_hdr = None;
                for (hi, (hname, htmpl)) in rule.inject_headers.iter_mut().enumerate() {
                    ui.push_id(("sess_rule_inj_hdr", idx, hi), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.add(egui::TextEdit::singleline(hname).desired_width(120.0).hint_text("Authorization"));
                            ui.add(egui::TextEdit::singleline(htmpl).desired_width(180.0).hint_text("Bearer {{token}}"));
                            if theme::plain_button(ui, p, "×", true).on_hover_text("Remove header").clicked() {
                                rem_hdr = Some(hi);
                            }
                        });
                    });
                }
                if let Some(hi) = rem_hdr {
                    rule.inject_headers.remove(hi);
                }
                if theme::plain_button(ui, p, "+ Header", true).clicked() {
                    rule.inject_headers.push((String::new(), String::new()));
                }
            });
            ui.end_row();
        });
    }
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(sel_id, i),
        None => {
            d.remove_temp::<usize>(sel_id);
        }
    });
    }
    if let Some(m) = rerun_macro {
        crate::actions::test_login_macro(app, m);
    }
    if open_browser_signin {
        let url = crate::ui_auth_modals::suggested_signin_url(app);
        app.project.browser_signin_modal = Some(crate::ui_auth_modals::BrowserSignInDraft::for_session(url));
    }
}

fn jwt_expiry_color(p: &Palette, state: crate::codec::JwtExpiryState) -> egui::Color32 {
    match state {
        crate::codec::JwtExpiryState::Valid { .. } => p.success,
        crate::codec::JwtExpiryState::ExpiringSoon { .. } => p.medium,
        crate::codec::JwtExpiryState::Expired { .. } => p.error,
    }
}

/// Recorded login macros with response extractors (regex, header, JSON pointer).
pub(super) fn login_macros(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut run_macro: Option<crate::session::LoginMacro> = None;
    let mut record_from_history = false;
    {
        let mut mgr = app.project.session.lock().unwrap_or_else(|e| e.into_inner());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if !mgr.macros.is_empty() {
                app.project.sess_macro_sel = app.project.sess_macro_sel.min(mgr.macros.len() - 1);
                let cur = mgr.macros[app.project.sess_macro_sel].name.clone();
                egui::ComboBox::from_id_salt("settings_login_macro_sel")
                    .selected_text(&cur)
                    .width(160.0)
                    .show_ui(ui, |ui| {
                        for (idx, m) in mgr.macros.iter().enumerate() {
                            ui.selectable_value(&mut app.project.sess_macro_sel, idx, &m.name);
                        }
                    });
            }
            ui.add(egui::TextEdit::singleline(&mut app.project.sess_new_macro_name).desired_width(130.0).hint_text("New macro name"));
            if theme::plain_button(ui, p, "Add", !app.project.sess_new_macro_name.trim().is_empty()).clicked() {
                mgr.macros.push(crate::session::LoginMacro::new_http(app.project.sess_new_macro_name.trim(), Vec::new()));
                app.project.sess_macro_sel = mgr.macros.len() - 1;
                app.project.sess_new_macro_name.clear();
            }
            if theme::plain_button(ui, p, "+ OAuth2 token macro", true).clicked() {
                app.project.oauth2_preset_modal = Some(crate::ui_auth_modals::OAuth2PresetDraft::default());
            }
            if !mgr.macros.is_empty() && theme::plain_button(ui, p, "Delete", true).clicked() {
                let removed_idx = app.project.sess_macro_sel;
                let max_steps = mgr.macros.iter().map(|m| m.step_count()).max().unwrap_or(0);
                let old_macros = mgr.macros.len();
                mgr.macros.remove(removed_idx);
                ui.data_mut(|d| {
                    for mi in removed_idx..old_macros {
                        for si in 0..max_steps {
                            d.remove_temp::<(String, String)>(egui::Id::new(("macro_step_hdr_draft", mi, si)));
                        }
                    }
                });
                app.project.sess_macro_sel = app.project.sess_macro_sel.min(mgr.macros.len().saturating_sub(1));
            }
            if !mgr.macros.is_empty()
                && !mgr.macros[app.project.sess_macro_sel].is_browser()
                && theme::plain_button(ui, p, "Add last Proxy req", true).clicked()
            {
                record_from_history = true;
            }
            if !mgr.macros.is_empty()
                && theme::plain_button(
                    ui,
                    p,
                    if app.project.sess_macro_running { "Running..." } else { "Test macro" },
                    !app.project.sess_macro_running && !mgr.macros[app.project.sess_macro_sel].is_empty(),
                )
                .clicked()
            {
                run_macro = Some(mgr.macros[app.project.sess_macro_sel].clone());
            }
        });
        if !app.project.sess_msg.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(&app.project.sess_msg).size(theme::FONT_CAPTION).color(p.disabled));
        }
        if let Some(trace) = &app.project.sess_macro_trace {
            ui.add_space(4.0);
            egui::CollapsingHeader::new(
                RichText::new(format!(
                    "Macro trace: {} ({} steps, {} ms, {})",
                    trace.macro_name,
                    trace.steps.len(),
                    trace.total_elapsed_ms,
                    if trace.succeeded { "OK" } else { "Failed" }
                ))
                .size(theme::FONT_CAPTION)
                .color(if trace.succeeded { p.success } else { p.error }),
            )
            .id_salt("macro_run_trace_header")
            .default_open(!trace.succeeded)
            .show(ui, |ui| {
                for st in &trace.steps {
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(bold(format!("Step {}: {} {}", st.step_index, st.method, st.url), theme::FONT_CAPTION).color(p.strong));
                            if !st.status.is_empty() {
                                theme::status_pill(ui, p, &st.status, p.badge_info);
                            }
                            ui.label(RichText::new(format!("{} ms | +{} cookies", st.elapsed_ms, st.set_cookies_added)).size(theme::FONT_CAPTION).color(p.disabled));
                        });
                        if let Some(err) = &st.error {
                            ui.label(RichText::new(err).size(theme::FONT_CAPTION).color(p.error));
                        }
                        for ex in &st.extractors {
                            let (txt, col) = match (&ex.matched, &ex.error) {
                                (Some(val), _) => {
                                    let preview = if val.len() > 28 { format!("{}...", &val[..val.floor_char_boundary(28)]) } else { val.clone() };
                                    (format!("{{{{{}}}}} ({}) -> {preview}", ex.var_name, ex.target.label()), p.success)
                                }
                                (None, Some(err)) => (format!("{{{{{}}}}} ({}) -> {err}", ex.var_name, ex.target.label()), p.error),
                                (None, None) => (format!("{{{{{}}}}} ({}) -> no match", ex.var_name, ex.target.label()), p.medium),
                            };
                            ui.label(RichText::new(txt).size(theme::FONT_CAPTION).monospace().color(col));
                        }
                        if !st.response_snippet.is_empty() {
                            ui.label(RichText::new(&st.response_snippet).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                        }
                    });
                }
            });
        }
        let macro_idx = app.project.sess_macro_sel;
        let is_browser_macro = mgr.macros.get(macro_idx).is_some_and(|m| m.is_browser());
        let referenced_secrets = mgr
            .macros
            .get(macro_idx)
            .map(|m| m.referenced_secrets())
            .unwrap_or_default();
        if is_browser_macro {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                theme::status_pill(ui, p, "Browser (CDP)", p.badge_info);
                ui.label(
                    RichText::new("Replayed headlessly on session expiry. Secrets below stay in RAM only (never written to .forge).")
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                );
            });
            if !referenced_secrets.is_empty() {
                ui.add_space(4.0);
                ui.label(bold("Runtime secrets (memory only)", theme::FONT_CAPTION).color(p.strong));
                egui::Grid::new(("browser_macro_secrets", macro_idx)).num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                    for key in &referenced_secrets {
                        let label = if key == "totp" {
                            "{{totp}} Base32 seed:".to_string()
                        } else {
                            format!("{{{{secret:{key}}}}}:")
                        };
                        theme::grid_label(ui, p, &label);
                        let mut val = mgr.runtime_secrets.get(key).cloned().unwrap_or_default();
                        if ui
                            .add(egui::TextEdit::singleline(&mut val).password(true).desired_width(220.0).hint_text("Memory only (or FORGEPROXY_SECRET_*)"))
                            .changed()
                        {
                            if val.is_empty() {
                                mgr.runtime_secrets.remove(key);
                            } else {
                                mgr.runtime_secrets.insert(key.clone(), val);
                            }
                        }
                        ui.end_row();
                    }
                });
            }
            if let Some(m) = mgr.macros.get_mut(macro_idx) {
                if let Some(steps) = m.browser_steps_mut() {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.menu_button("Add step", |ui| {
                            use crate::cdp::BrowserLoginStep;
                            if ui.button("Navigate").clicked() {
                                steps.push(BrowserLoginStep::Navigate { url: String::new() });
                                ui.close_menu();
                            }
                            if ui.button("Fill").clicked() {
                                steps.push(BrowserLoginStep::Fill {
                                    selector: String::new(),
                                    value: String::new(),
                                });
                                ui.close_menu();
                            }
                            if ui.button("Click").clicked() {
                                steps.push(BrowserLoginStep::Click {
                                    selector: String::new(),
                                });
                                ui.close_menu();
                            }
                            if ui.button("Wait for selector").clicked() {
                                steps.push(BrowserLoginStep::WaitForSelector {
                                    selector: String::new(),
                                    timeout_ms: 5_000,
                                });
                                ui.close_menu();
                            }
                            if ui.button("Wait for URL").clicked() {
                                steps.push(BrowserLoginStep::WaitForUrl {
                                    pattern: String::new(),
                                    timeout_ms: 5_000,
                                });
                                ui.close_menu();
                            }
                            if ui.button("Wait (ms)").clicked() {
                                steps.push(BrowserLoginStep::WaitMs { ms: 500 });
                                ui.close_menu();
                            }
                        });
                    });
                    let mut rem_step = None;
                    for (si, step) in steps.iter_mut().enumerate() {
                        ui.add_space(4.0);
                        ui.push_id(("browser_step_card", macro_idx, si), |ui| {
                            egui::Frame::new()
                                .fill(p.deep)
                                .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
                                .corner_radius(egui::CornerRadius::same(p.corner))
                                .inner_margin(egui::Margin::same(6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let kind_lbl = match step {
                                            crate::cdp::BrowserLoginStep::Navigate { .. } => "Navigate",
                                            crate::cdp::BrowserLoginStep::Fill { .. } => "Fill",
                                            crate::cdp::BrowserLoginStep::Click { .. } => "Click",
                                            crate::cdp::BrowserLoginStep::WaitForSelector { .. } => "WaitForSelector",
                                            crate::cdp::BrowserLoginStep::WaitForUrl { .. } => "WaitForUrl",
                                            crate::cdp::BrowserLoginStep::WaitMs { .. } => "WaitMs",
                                        };
                                        ui.label(bold(format!("{}. {kind_lbl}", si + 1), theme::FONT_CAPTION).color(p.strong));
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if theme::plain_button(ui, p, "×", true).on_hover_text("Remove step").clicked() {
                                                rem_step = Some(si);
                                            }
                                            match step {
                                                crate::cdp::BrowserLoginStep::Navigate { url } => {
                                                    let w = (ui.available_width() - 4.0).max(80.0);
                                                    ui.add(egui::TextEdit::singleline(url).desired_width(w));
                                                }
                                                crate::cdp::BrowserLoginStep::Fill { selector, value } => {
                                                    let is_secret = crate::cdp::is_secret_placeholder(value);
                                                    let half = ((ui.available_width() - 10.0) * 0.5).max(60.0);
                                                    if is_secret {
                                                        ui.label(RichText::new(value.as_str()).size(theme::FONT_CAPTION).monospace().color(p.medium));
                                                    } else {
                                                        ui.add(egui::TextEdit::singleline(value).desired_width(half).hint_text("value or {{secret:password}}"));
                                                    }
                                                    ui.add(egui::TextEdit::singleline(selector).desired_width(half).hint_text("CSS selector"));
                                                }
                                                crate::cdp::BrowserLoginStep::Click { selector } => {
                                                    let w = (ui.available_width() - 4.0).max(80.0);
                                                    ui.add(egui::TextEdit::singleline(selector).desired_width(w));
                                                }
                                                crate::cdp::BrowserLoginStep::WaitForSelector { selector, timeout_ms } => {
                                                    ui.add(egui::DragValue::new(timeout_ms).range(100..=60000).suffix(" ms"));
                                                    let w = (ui.available_width() - 4.0).max(80.0);
                                                    ui.add(egui::TextEdit::singleline(selector).desired_width(w));
                                                }
                                                crate::cdp::BrowserLoginStep::WaitForUrl { pattern, timeout_ms } => {
                                                    ui.add(egui::DragValue::new(timeout_ms).range(100..=60000).suffix(" ms"));
                                                    let w = (ui.available_width() - 4.0).max(80.0);
                                                    ui.add(egui::TextEdit::singleline(pattern).desired_width(w).hint_text("substring or /regex/"));
                                                }
                                                crate::cdp::BrowserLoginStep::WaitMs { ms } => {
                                                    ui.add(egui::DragValue::new(ms).range(0..=30000).suffix(" ms"));
                                                }
                                            }
                                        });
                                    });
                                });
                        });
                    }
                    if let Some(si) = rem_step {
                        steps.remove(si);
                    }
                }
            }
        } else if let Some(steps) = mgr.macros.get_mut(macro_idx).and_then(|m| m.http_steps_mut()) {
            ui.add_space(6.0);
            if theme::plain_button(ui, p, "Add step", true).clicked() {
                steps.push(crate::session::MacroStep { method: "POST".into(), ..Default::default() });
            }
            let mut rem_step = None;
            for (si, step) in steps.iter_mut().enumerate() {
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
                let old_len = steps.len();
                steps.remove(si);
                ui.data_mut(|d| {
                    for k in si..old_len {
                        d.remove_temp::<(String, String)>(egui::Id::new(("macro_step_hdr_draft", app.sess_macro_sel, k)));
                    }
                });
            }
        }
    }
    if record_from_history {
        if let Some(row) = app.global.history.rows().iter().rev().find(|r| r.tool == "Proxy").cloned() {
            if let Some(entry) = app.global.history.load(row.id) {
                let raw = entry.request.text();
                let base = crate::insertion::BaseRequest::from_raw(&entry.url, &raw);
                let mut mgr = app.project.session.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(steps) = mgr.macros.get_mut(app.project.sess_macro_sel).and_then(|m| m.http_steps_mut()) {
                    steps.push(crate::session::MacroStep {
                        method: base.method,
                        url: base.url,
                        headers: base.headers,
                        body: base.body,
                        extractors: Vec::new(),
                    });
                    app.project.sess_msg = format!("Added step {} {} from Proxy history.", entry.method, entry.path);
                }
            }
        } else {
            app.project.sess_msg = "No Proxy history request found to record.".into();
        }
    }
    if let Some(m) = run_macro {
        crate::actions::test_login_macro(app, m);
    }
}

/// Secondary user and anonymous identities for multi-user access-control comparison.
pub(super) fn user_identities(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut open_signin_for: Option<(usize, String)> = None;
    {
    let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
    let macro_names: Vec<String> = mgr.macros.iter().map(|m| m.name.clone()).collect();
    let sel_id = egui::Id::new("user_identity_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(sel_id));
    sel = sel.filter(|&i| i < mgr.identities.len());
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            if theme::side_button(ui, p, "Add", true).clicked() {
                let n = mgr.identities.len() + 1;
                mgr.identities.push(crate::session::UserIdentity {
                    name: format!("User {n}"),
                    enabled: true,
                    role: "low-priv".into(),
                    ..Default::default()
                });
                sel = Some(mgr.identities.len() - 1);
            }
            if theme::side_button(ui, p, "Anon", true).on_hover_text("Add Anonymous identity").clicked() {
                mgr.identities.push(crate::session::UserIdentity {
                    name: "Anonymous".into(),
                    enabled: true,
                    role: "anonymous".into(),
                    ..Default::default()
                });
                sel = Some(mgr.identities.len() - 1);
            }
            if theme::side_button(ui, p, "Remove", sel.is_some()).clicked() {
                if let Some(i) = sel {
                    mgr.identities.remove(i);
                    sel = None;
                }
            }
        });
        const COLS: [(f32, f32); 4] = [(44.0, 0.0), (140.0, 0.4), (100.0, 0.25), (120.0, 0.35)];
        theme::fitted_table(ui, p, "user_identities_table", 120.0, &COLS, |ui, w| {
            theme::table_header(ui, p, &[("On", w[0]), ("Name", w[1]), ("Role", w[2]), ("Auth source", w[3])]);
            let identities_len = mgr.identities.len();
            let mut render_rows = |ui: &mut Ui| {
                if mgr.identities.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.label(RichText::new("No secondary user identities configured.").size(theme::FONT_CAPTION).color(p.disabled));
                    });
                }
                for (i, id) in mgr.identities.iter_mut().enumerate() {
                    let is_sel = sel == Some(i);
                    let fg = if is_sel { p.selection_text } else { p.text };
                    let (row, cells) = theme::table_row_cells(ui, p, ("ui_row", i), w, theme::WIDGET_ROW_HEIGHT, is_sel, i % 2 == 1, None);
                    let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("ui_cb", i)).max_rect(cells[0]));
                    cb_ui.spacing_mut().interact_size.y = 18.0;
                    let cb_resp = cb_ui.centered_and_justified(|ui| ui.checkbox(&mut id.enabled, "")).inner;
                    theme::cell_text(ui, cells[1], &id.name, fg);
                    theme::cell_text(ui, cells[2], &id.role, fg);
                    let source = if id.macro_name.is_empty() { "Static creds" } else { &id.macro_name };
                    theme::cell_text(ui, cells[3], source, fg);
                    if !cb_resp.clicked() && row.clicked() {
                        sel = Some(i);
                    }
                }
            };
            if identities_len > 4 {
                egui::ScrollArea::vertical().id_salt("user_identities_rows").max_height(96.0).min_scrolled_height(96.0).auto_shrink([false, false]).show(ui, render_rows);
            } else {
                render_rows(ui);
            }
        });
    });
    if let Some(idx) = sel.filter(|&i| i < mgr.identities.len()) {
        let id = &mut mgr.identities[idx];
        ui.add_space(6.0);
        egui::Grid::new(("user_identity_edit", idx)).num_columns(2).spacing([10.0, 5.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Name / Role:");
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut id.name).desired_width(140.0).hint_text("Name"));
                ui.add(egui::TextEdit::singleline(&mut id.role).desired_width(110.0).hint_text("role"));
            });
            ui.end_row();
            theme::grid_label(ui, p, "Auth source:");
            egui::ComboBox::from_id_salt(("user_id_macro", idx))
                .selected_text(if id.macro_name.is_empty() { "Static creds" } else { &id.macro_name })
                .width(160.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut id.macro_name, String::new(), "Static creds");
                    for mn in &macro_names {
                        ui.selectable_value(&mut id.macro_name, mn.clone(), mn);
                    }
                });
            ui.end_row();
            theme::grid_label(ui, p, "Cookie:");
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut id.cookie_header).desired_width(240.0).hint_text("sid=user_b"));
                if theme::plain_button(ui, p, "Sign in with Browser...", app.project.browser_signin_handle.is_none()).clicked() {
                    open_signin_for = Some((idx, id.name.clone()));
                }
            });
            ui.end_row();
            theme::grid_label(ui, p, "Headers:");
            ui.vertical(|ui| {
                let mut rem_hdr = None;
                for (hi, (hname, hval)) in id.headers.iter_mut().enumerate() {
                    ui.push_id(("user_id_hdr", idx, hi), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.add(egui::TextEdit::singleline(hname).desired_width(120.0).hint_text("Authorization / X-API-Key"));
                            ui.add(egui::TextEdit::singleline(hval).desired_width(180.0).hint_text("Bearer ..."));
                            if theme::plain_button(ui, p, "×", true).on_hover_text("Remove header").clicked() {
                                rem_hdr = Some(hi);
                            }
                            if let Some(exp) = crate::codec::jwt_expiry_now(hval) {
                                theme::status_pill(ui, p, &exp.label, jwt_expiry_color(p, exp.state));
                            }
                        });
                    });
                }
                if let Some(hi) = rem_hdr {
                    id.headers.remove(hi);
                }
                if theme::plain_button(ui, p, "+ Header", true).clicked() {
                    id.headers.push((String::new(), String::new()));
                }
            });
            ui.end_row();
        });
    }
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(sel_id, i),
        None => {
            d.remove_temp::<usize>(sel_id);
        }
    });
    }
    if let Some((idx, name)) = open_signin_for {
        let url = crate::ui_auth_modals::suggested_signin_url(app);
        app.project.browser_signin_modal = Some(crate::ui_auth_modals::BrowserSignInDraft::for_identity(url, idx, name));
    }
}

/// Settings > Authentication > Platform authentication: per-host Basic/Bearer/Digest/NTLM/API Key.
pub(super) fn platform_auth(app: &mut App, ui: &mut Ui, p: &Palette) {
    use crate::auth::{AuthScheme, PlatformAuthRule};
    let mut test_rule: Option<PlatformAuthRule> = None;
    let sel_id = egui::Id::new("platform_auth_sel");
    let mut sel: Option<usize> = ui.data(|d| d.get_temp(sel_id));
    {
        let rules = match &mut app.overrides.platform_auth {
            Some(v) => v,
            None => &mut app.global.settings.platform_auth,
        };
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
                        let host_display = if r.path_prefix.trim().is_empty() {
                            r.host.clone()
                        } else {
                            format!("{}{}", r.host, r.path_prefix.trim())
                        };
                        let ident = match r.scheme {
                            AuthScheme::Bearer => if r.token.trim().is_empty() { "(unset)".into() } else { "Bearer token".into() },
                            AuthScheme::ApiKey => {
                                if r.token.trim().is_empty() {
                                    "(unset)".into()
                                } else {
                                    crate::auth::api_key_header_name(r).to_string()
                                }
                            }
                            AuthScheme::Ntlm if !r.domain.trim().is_empty() => format!("{}\\{}", r.domain.trim(), r.username),
                            _ => r.username.clone(),
                        };
                        let (row, cells) = theme::table_row_cells(ui, p, ("pa_row", i), w, theme::WIDGET_ROW_HEIGHT, is_sel, i % 2 == 1, None);
                        let mut cb_ui = ui.new_child(egui::UiBuilder::new().id_salt(("pa_cb", i)).max_rect(cells[0]));
                        cb_ui.spacing_mut().interact_size.y = 18.0;
                        let cb_resp = cb_ui.centered_and_justified(|ui| ui.checkbox(&mut r.enabled, "")).inner;
                        theme::cell_text(ui, cells[1], &host_display, fg);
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
                theme::grid_label(ui, p, "Path prefix:");
                ui.add(egui::TextEdit::singleline(&mut r.path_prefix).desired_width(220.0).hint_text("optional (e.g. /api/)"));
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
                match r.scheme {
                    AuthScheme::Bearer => {
                        theme::grid_label(ui, p, "Token:");
                        ui.horizontal_wrapped(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut r.token).password(true).desired_width(240.0).hint_text("eyJ..."));
                            if let Some(exp) = crate::codec::jwt_expiry_now(&r.token) {
                                theme::status_pill(ui, p, &exp.label, jwt_expiry_color(p, exp.state));
                            }
                        });
                        ui.end_row();
                    }
                    AuthScheme::ApiKey => {
                        theme::grid_label(ui, p, "Header name:");
                        ui.add(egui::TextEdit::singleline(&mut r.header_name).desired_width(220.0).hint_text("X-API-Key"));
                        ui.end_row();
                        theme::grid_label(ui, p, "API key:");
                        ui.add(egui::TextEdit::singleline(&mut r.token).password(true).desired_width(240.0).hint_text("secret key value"));
                        ui.end_row();
                    }
                    AuthScheme::Basic | AuthScheme::Digest | AuthScheme::Ntlm => {
                        if r.scheme == AuthScheme::Ntlm {
                            theme::grid_label(ui, p, "Domain:");
                            ui.add(egui::TextEdit::singleline(&mut r.domain).desired_width(180.0).hint_text("optional (e.g. CORP)"));
                            ui.end_row();
                            theme::grid_label(ui, p, "Workstation:");
                            ui.add(egui::TextEdit::singleline(&mut r.workstation).desired_width(180.0).hint_text("optional (default FORGEPROXY)"));
                            ui.end_row();
                        }
                        theme::grid_label(ui, p, "Username:");
                        ui.add(egui::TextEdit::singleline(&mut r.username).desired_width(180.0));
                        ui.end_row();
                        theme::grid_label(ui, p, "Password:");
                        ui.add(egui::TextEdit::singleline(&mut r.password).password(true).desired_width(180.0));
                        ui.end_row();
                    }
                }
                if matches!(r.scheme, AuthScheme::Basic | AuthScheme::Bearer | AuthScheme::ApiKey) {
                    theme::grid_label(ui, p, "Overwrite header:");
                    ui.checkbox(&mut r.overwrite_existing, "Replace existing header if already present");
                    ui.end_row();
                }
            });
            if r.enabled {
                if let Some(warn) = crate::auth::validate_platform_auth(r) {
                    ui.add_space(4.0);
                    ui.label(RichText::new(warn).size(theme::FONT_CAPTION).color(p.medium));
                }
            }
            test_rule = Some(r.clone());
        }
    }
    if let Some(rule) = test_rule {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Test URL:").size(theme::FONT_CAPTION).color(p.disabled));
            ui.add(egui::TextEdit::singleline(&mut app.global.pa_test_url).desired_width(240.0).hint_text("https://api.internal/v1/me"));
            let can_test = !app.global.pa_test_running && !app.global.pa_test_url.trim().is_empty();
            if theme::plain_button(ui, p, if app.global.pa_test_running { "Testing..." } else { "Test rule" }, can_test).clicked() {
                let url = app.global.pa_test_url.clone();
                crate::actions::test_platform_auth(app, rule, url);
            }
        });
        if !app.global.pa_test_msg.is_empty() {
            ui.add_space(2.0);
            ui.label(RichText::new(&app.global.pa_test_msg).size(theme::FONT_CAPTION).color(p.disabled));
        }
    }
    ui.data_mut(|d| match sel {
        Some(i) => d.insert_temp(sel_id, i),
        None => {
            d.remove_temp::<usize>(sel_id);
        }
    });
}
