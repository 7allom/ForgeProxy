use super::*;

// ---- Repeater (picture-17) ----------------------------------------------
pub fn repeater(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut send = false;
    let mut cancel_active = false;
    let mut send_group: Option<(String, crate::repeater::GroupSendMode)> = None;
    let mut to_sequencer: Option<(String, String)> = None;
    let mut add_manual_finding: Option<crate::state::ManualFindingDraft> = None;
    if app.rep_ws_mode {
        ui.horizontal(|ui| {
            ui.label(bold("WebSocket Replay", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut mode_idx = u8::from(app.rep_ws_mode);
                theme::segmented(ui, p, &["HTTP", "WebSocket"], &mut mode_idx);
                app.rep_ws_mode = mode_idx == 1;
            });
        });
        ui.add_space(6.0);
        ws_repeater(app, ui, p);
        return;
    }
    repeater_tab_strip(app, ui, p, &mut send_group);
    ui.add_space(6.0);
    if app.repeater_tabs.is_empty() {
        app.add_repeater_tab("GET", "", "");
    }
    let i = app.active_repeater_tab.min(app.repeater_tabs.len() - 1);
    app.active_repeater_tab = i;
    let tab_id = app.repeater_tabs[i].id;
    let url_before = app.repeater_tabs[i].url.clone();
    let request_before = app.repeater_tabs[i].request.clone();
    let active_group = app.repeater_tabs[i].group.clone();
    let identities: Vec<String> = app
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .identities
        .iter()
        .filter(|id| id.enabled && !id.name.trim().is_empty())
        .map(|id| id.name.clone())
        .collect();
    let bar_avail = ui.available_width().max(0.0);
    let compact_bar = bar_avail < 860.0;
    let draw_nav_group = |ui: &mut Ui, tab: &mut crate::repeater::RepeaterTab| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            if theme::plain_button(ui, p, "<", tab.can_go_back()).on_hover_text("Previous exchange in tab history").clicked() {
                tab.go_back();
            }
            if theme::plain_button(ui, p, ">", tab.can_go_forward()).on_hover_text("Next exchange in tab history").clicked() {
                tab.go_forward();
            }
            if !tab.history.is_empty() {
                let cur = tab.history_pos.map_or(tab.history.len(), |p| p + 1);
                let hist_label = format!("{cur}/{}", tab.history.len());
                theme::menu_button(ui, p, ("rep_hist", tab_id), &hist_label, |ui| {
                    let mut jump = None;
                    egui::ScrollArea::vertical().id_salt(("rep_hist_scroll", tab_id)).max_height(280.0).auto_shrink([false, true]).show(ui, |ui| {
                        for (hidx, ex) in tab.history.iter().enumerate().rev() {
                            let time = crate::history::time_of_day(ex.time_ms);
                            let timing = ex.response_time_ms.map(|ms| format!(" ({ms} ms)")).unwrap_or_default();
                            let entry_lbl = format!("#{} {time} {} {}{timing}", hidx + 1, ex.method, ex.status_text);
                            if ui.selectable_label(tab.history_pos == Some(hidx), entry_lbl).clicked() {
                                jump = Some(hidx);
                                theme::close_bar_popup(ui);
                            }
                        }
                    });
                    if let Some(hidx) = jump {
                        tab.select_history(hidx);
                    }
                }).on_hover_text("Tab send history");
            }
        });
    };
    let draw_method_combo = |ui: &mut Ui, tab: &mut crate::repeater::RepeaterTab| {
        if let Some(m) = actions::request_method(&tab.request) { tab.method = m; }
        let shown = tab.method.clone();
        egui::ComboBox::from_id_salt(("rep_m", tab_id)).width(76.0).selected_text(&shown)
            .show_ui(ui, |ui| { for m in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] { ui.selectable_value(&mut tab.method, m.to_string(), m); } });
        if tab.method != shown {
            tab.request = actions::set_request_method(&tab.request, &tab.method);
        }
    };
    let draw_proto_controls = |ui: &mut Ui, tab: &mut crate::repeater::RepeaterTab| {
        egui::ComboBox::from_id_salt(("rep_hver", tab_id))
            .width(70.0)
            .selected_text(tab.http_version.label())
            .show_ui(ui, |ui| {
                for v in crate::repeater::HttpVersion::ALL {
                    ui.selectable_value(&mut tab.http_version, v, v.label());
                }
            })
            .response
            .on_hover_text("HTTP protocol version: Auto negotiates HTTP/2 over ALPN on HTTPS when enabled, or choose HTTP/1.1 / HTTP/2 explicitly");
        if theme::pill(ui, p, "Auto CL", tab.update_content_length)
            .on_hover_text("Automatically sync Content-Length to body length before sending; turn off to send custom/mismatched Content-Length headers verbatim")
            .clicked()
        {
            tab.update_content_length = !tab.update_content_length;
        }
        if !identities.is_empty() || tab.identity.is_some() {
            let missing_identity = tab.identity.as_deref().is_some_and(|n| {
                n != crate::repeater::ANONYMOUS_IDENTITY && !identities.iter().any(|i| i == n)
            });
            let id_label = match tab.identity.as_deref() {
                None => "Primary".to_string(),
                Some(crate::repeater::ANONYMOUS_IDENTITY) => "Anonymous".to_string(),
                Some(name) if missing_identity => format!("{name} (missing)"),
                Some(name) => name.to_string(),
            };
            let selected = if missing_identity {
                egui::RichText::new(&id_label).color(p.error)
            } else {
                egui::RichText::new(&id_label)
            };
            ui.label(egui::RichText::new("Identity:").size(theme::FONT_CAPTION).color(p.text));
            let resp = egui::ComboBox::from_id_salt(("rep_identity", tab_id))
                .width(120.0)
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut tab.identity, None, "Primary (request as-is)");
                    ui.selectable_value(
                        &mut tab.identity,
                        Some(crate::repeater::ANONYMOUS_IDENTITY.to_string()),
                        "Anonymous (strip auth)",
                    );
                    for name in &identities {
                        ui.selectable_value(&mut tab.identity, Some(name.clone()), name);
                    }
                })
                .response;
            resp.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::ComboBox, ui.is_enabled(), &id_label)
            });
            resp.on_hover_text("Override outgoing Cookie / Authorization / API-key headers for this send without modifying the editor buffer; missing or disabled identities must be reset to Primary or re-enabled before sending");
        }
    };
    let draw_right_controls = |ui: &mut Ui,
                               tab: &mut crate::repeater::RepeaterTab,
                               inspector: &mut crate::ui_inspector::InspectorState,
                               send: &mut bool,
                               cancel_active: &mut bool,
                               send_group: &mut Option<(String, crate::repeater::GroupSendMode)>,
                               to_sequencer: &mut Option<(String, String)>,
                               add_manual_finding: &mut Option<crate::state::ManualFindingDraft>| {
        let split_id = egui::Id::new("rep_vertical_split");
        let mut vertical_split: bool = ui.ctx().data(|d| d.get_temp(split_id)).unwrap_or(false);
        let split_lbl = if vertical_split { "Split: V" } else { "Split: H" };
        if theme::compact_button(ui, p, split_lbl, true)
            .on_hover_text("Toggle side-by-side (H) or top-bottom (V) Request/Response layout")
            .clicked()
        {
            vertical_split = !vertical_split;
            ui.ctx().data_mut(|d| d.insert_temp(split_id, vertical_split));
        }
        crate::ui_inspector::toggle_button(ui, inspector);
        theme::chrome_divider(ui, p);
        let can_add_finding = !tab.url.trim().is_empty() || !tab.request.trim().is_empty();
        let can_send = tab.can_send();
        theme::menu_button_aligned(ui, p, ("rep_actions", tab_id), "Actions", theme::PopupEdge::Right, |ui| {
            if let Some(grp) = &active_group {
                if theme::context_menu_item(ui, p, &format!("Send group \"{grp}\" sequentially"), None, true).clicked() {
                    *send_group = Some((grp.clone(), crate::repeater::GroupSendMode::Sequential));
                    theme::close_bar_popup(ui);
                }
                if theme::context_menu_item(ui, p, &format!("Send group \"{grp}\" in parallel"), None, true).clicked() {
                    *send_group = Some((grp.clone(), crate::repeater::GroupSendMode::Parallel));
                    theme::close_bar_popup(ui);
                }
                ui.separator();
            }
            if theme::context_menu_item(ui, p, "Copy as cURL", None, can_send).clicked() {
                ui.ctx().copy_text(crate::export::to_curl(&tab.request, &actions::origin_of(&tab.url)));
                theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied as cURL");
                theme::close_bar_popup(ui);
            }
            if theme::context_menu_item(ui, p, "Send to Sequencer", None, can_send).clicked() {
                *to_sequencer = Some((tab.url.clone(), tab.request.clone()));
                theme::close_bar_popup(ui);
            }
            if theme::context_menu_item(ui, p, "Add manual finding…", None, can_add_finding).clicked() {
                *add_manual_finding = Some(crate::state::ManualFindingDraft::from_exchange(
                    &tab.url,
                    &tab.method,
                    &tab.request,
                    tab.response.as_deref().unwrap_or(""),
                    None,
                ));
                theme::close_bar_popup(ui);
            }
        }).on_hover_text("More request actions");
        if tab.waiting {
            if theme::plain_button(ui, p, "Cancel", true).on_hover_text("Cancel waiting for this response").clicked() {
                *cancel_active = true;
            }
        } else if theme::action_button(ui, p, "Send", can_send, egui::vec2(72.0, theme::CONTROL_H))
            .on_disabled_hover_text("Write a request first").clicked() {
            *send = true;
        }
    };
    if compact_bar {
        ui.horizontal(|ui| {
            let tab = &mut app.project.repeater_tabs[i];
            draw_method_combo(ui, tab);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                draw_right_controls(ui, tab, &mut app.global.inspector, &mut send, &mut cancel_active, &mut send_group, &mut to_sequencer, &mut add_manual_finding);
                let room = (ui.available_width() - ui.spacing().item_spacing.x).max(0.0);
                if room >= 24.0 {
                    let url_resp = ui.add(egui::TextEdit::singleline(&mut tab.url).id_salt(("rep_url", tab_id)).hint_text("https://target.example/").desired_width(room));
                    if !tab.url.is_empty() {
                        url_resp.on_hover_text(&tab.url);
                    }
                }
            });
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let tab = &mut app.project.repeater_tabs[i];
            draw_nav_group(ui, tab);
            theme::chrome_divider(ui, p);
            draw_proto_controls(ui, tab);
        });
    } else {
        ui.horizontal(|ui| {
            let tab = &mut app.project.repeater_tabs[i];
            draw_nav_group(ui, tab);
            theme::chrome_divider(ui, p);
            draw_method_combo(ui, tab);
            draw_proto_controls(ui, tab);
            theme::chrome_divider(ui, p);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                draw_right_controls(ui, tab, &mut app.global.inspector, &mut send, &mut cancel_active, &mut send_group, &mut to_sequencer, &mut add_manual_finding);
                let room = (ui.available_width() - ui.spacing().item_spacing.x).max(0.0);
                if room >= 24.0 {
                    let url_resp = ui.add(egui::TextEdit::singleline(&mut tab.url).id_salt(("rep_url", tab_id)).hint_text("https://target.example/").desired_width(room));
                    if !tab.url.is_empty() {
                        url_resp.on_hover_text(&tab.url);
                    }
                }
            });
        });
    }
    ui.add_space(6.0);
    {
        let tab = &mut app.project.repeater_tabs[i];
        crate::ui_inspector::inspector_panel_editable(ui, p, &mut app.global.inspector, "repeater", &tab_id.to_string(), &mut tab.request, tab.response.as_deref());
    }
    let width = ui.available_width().max(0.0);
    const GAP: i8 = 6;
    let header = |ui: &mut Ui, title: &str, status: &str, badges: &[String], jwt_btn: Option<(&str, &mut bool)>| {
        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 22.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.label(bold(title, theme::FONT_UI).color(p.strong));
            if status.is_empty() && jwt_btn.is_none() {
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if let Some((label, clicked)) = jwt_btn {
                    if theme::compact_button(ui, p, label, true)
                        .on_hover_text("Verify, edit claims, and re-sign JWT using shared Decoder helper")
                        .clicked()
                    {
                        *clicked = true;
                    }
                }
                if !status.is_empty() {
                    for b in badges.iter().rev() {
                        egui::Frame::new()
                            .fill(p.deep)
                            .stroke(Stroke::new(1.0_f32, p.border_subtle))
                            .corner_radius(egui::CornerRadius::same(p.corner))
                            .inner_margin(egui::Margin::symmetric(5, 1))
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(b).size(theme::FONT_CAPTION).monospace().color(p.disabled));
                            });
                    }
                    let scol = crate::ui_core::status_color(p, status);
                    let short_status = if status.chars().count() > 28 {
                        format!("{}…", status.chars().take(27).collect::<String>())
                    } else {
                        status.to_string()
                    };
                    theme::status_badge(ui, p, &short_status, scol).on_hover_text(status);
                }
            });
        });
        ui.add_space(4.0);
    };
    if app.repeater_tabs.get(i).is_some_and(|t| t.id == tab_id)
        && (app.repeater_tabs[i].url != url_before || app.repeater_tabs[i].request != request_before)
    {
        sync_repeater_target(&mut app.repeater_tabs[i], &url_before, &request_before);
    }
    let url_after_bar = app.repeater_tabs[i].url.clone();
    let req_after_bar = app.repeater_tabs[i].request.clone();
    let tab_url = url_after_bar.clone();
    let tab_req = req_after_bar.clone();
    let tab_resp = app.repeater_tabs[i].response.clone();
    let tab_waiting = app.repeater_tabs[i].waiting;
    let tab_title = app.repeater_tabs[i].title.clone();
    let send_hint = crate::hotkeys::label_for(&app.global.settings.hotkeys, crate::hotkeys::Action::SendRequest)
        .unwrap_or_else(|| crate::hotkeys::command_chord("Space"));
    let vertical_split: bool = ui.ctx().data(|d| d.get_temp(egui::Id::new("rep_vertical_split"))).unwrap_or(false);
    let draw_response_pane = |app: &mut App, ui: &mut Ui| {
        let (status, badges) = response_summary(&app.repeater_tabs[i]);
        let resp_jwt = tab_resp.as_deref().and_then(crate::jwt::extract_jwt_in_text);
        let mut open_resp_jwt = false;
        header(
            ui,
            "Response",
            &status,
            &badges,
            resp_jwt.as_ref().map(|_| ("Inspect JWT", &mut open_resp_jwt)),
        );
        if open_resp_jwt {
            if let Some((_, tok)) = resp_jwt {
                let editor = crate::state::JwtEditorState {
                    secret: app.project.jwt_editor.secret.clone(),
                    ..Default::default()
                };
                app.project.jwt_modal = Some(crate::state::JwtModalState {
                    title: format!("JWT in Response ({tab_title})"),
                    token: tok,
                    editor,
                    target_request_tab: None,
                });
            }
        }
        if tab_resp.is_none() && !tab_waiting {
            let _ = theme::empty_state(
                ui,
                p,
                EmptyIcon::History,
                "No response yet",
                &format!("Press {send_hint} or click Send to execute this request."),
                None,
            );
            return;
        }
        let h = (ui.available_height() - 2.0).max(40.0);
        let view_id = format!("rep_resp:{tab_id}");
        if app.repeater_tabs[i].view_mode != crate::view_mode::MessageViewMode::Raw
            && !editor::has_view_mode(ui.ctx(), &view_id)
        {
            editor::set_view_mode(ui.ctx(), &view_id, app.repeater_tabs[i].view_mode);
        }
        let text = tab_resp.as_deref().unwrap_or("");
        let out = editor::message_view(ui, p, &view_id, text, h);
        if editor::has_view_mode(ui.ctx(), &view_id) {
            app.repeater_tabs[i].view_mode = editor::view_mode(ui.ctx(), &view_id);
        }
        let what = format!("Repeater tab {tab_title} response");
        attach_view_context_menu(&out, text, app, Tab::Repeater, &tab_url, &tab_req, tab_resp.as_deref(), &what);
    };
    let draw_request_pane = |app: &mut App, ui: &mut Ui| {
        let req_jwt = crate::jwt::extract_jwt_in_text(&app.repeater_tabs[i].request);
        let mut open_req_jwt = false;
        header(
            ui,
            "Request",
            "",
            &[],
            req_jwt.as_ref().map(|_| ("Edit JWT", &mut open_req_jwt)),
        );
        if open_req_jwt {
            if let Some((_, tok)) = req_jwt {
                let editor = crate::state::JwtEditorState {
                    secret: app.project.jwt_editor.secret.clone(),
                    ..Default::default()
                };
                app.project.jwt_modal = Some(crate::state::JwtModalState {
                    title: format!("Edit JWT in Request ({tab_title})"),
                    token: tok,
                    editor,
                    target_request_tab: Some(tab_id),
                });
            }
        }
        let req_id = format!("rep_req:{tab_id}");
        editor::editor_action_bar(ui, p, &req_id, &app.repeater_tabs[i].request);
        let h = (ui.available_height() - 2.0).max(40.0);
        let out = editor::message_editor(ui, p, &req_id, &mut app.repeater_tabs[i].request, true, false, h);
        if app.repeater_tabs.get(i).is_some_and(|t| t.id == tab_id) {
            if app.repeater_tabs[i].request != req_after_bar {
                app.repeater_tabs[i].raw_body = None;
            }
            sync_repeater_target(&mut app.repeater_tabs[i], &url_after_bar, &req_after_bar);
        }
        let cur_url = app.repeater_tabs[i].url.clone();
        let cur_req = app.repeater_tabs[i].request.clone();
        let what = format!("Repeater tab {tab_title} request");
        if let Some(c) = attach_editable_context_menu(&out, &cur_req, app, Tab::Repeater, &cur_url, tab_resp.as_deref(), &what) {
            if let Some(t) = app.repeater_tabs.get_mut(i).filter(|t| t.id == tab_id) {
                c.apply_to(&mut t.request);
                t.raw_body = None;
                sync_repeater_target(t, &url_after_bar, &req_after_bar);
            }
        }
    };
    if vertical_split {
        let avail_h = ui.available_height().max(0.0);
        let min_h = (avail_h * 0.25).max(0.0);
        let max_h = (avail_h * 0.75).max(min_h);
        egui::TopBottomPanel::bottom("rep_response_pane_v")
            .resizable(true)
            .default_height((avail_h / 2.0).clamp(min_h, max_h))
            .height_range(min_h..=max_h)
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: GAP, ..Default::default() }))
            .show_separator_line(true)
            .show_inside(ui, |ui| {
                ui.set_min_height(ui.max_rect().height());
                draw_response_pane(app, ui);
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { bottom: GAP, ..Default::default() }))
            .show_inside(ui, |ui| draw_request_pane(app, ui));
    } else {
        let min_w = (width * 0.25).max(0.0);
        let max_w = (width * 0.75).max(min_w);
        egui::SidePanel::right("rep_response_pane")
            .resizable(true)
            .default_width((width / 2.0).clamp(min_w, max_w))
            .width_range(min_w..=max_w)
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { left: GAP, ..Default::default() }))
            .show_separator_line(true)
            .show_inside(ui, |ui| draw_response_pane(app, ui));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { right: GAP, ..Default::default() }))
            .show_inside(ui, |ui| draw_request_pane(app, ui));
    }
    if let Some(draft) = add_manual_finding {
        crate::ui_dash::open_manual_finding(app, draft);
        return;
    }
    if let Some((url, template)) = to_sequencer {
        actions::send_to_sequencer(app, &url, &template);
        return;
    }
    if cancel_active {
        app.rep_mut().cancel_send();
    } else if let Some((grp, mode)) = send_group {
        actions::send_repeater_group(app, &grp, mode);
    } else if send {
        actions::send_repeater(app);
    }
    super::decoder_tab::jwt_modal_window(app, ui, p);
}

/// What goes next to "Response": the status line ("200 OK", "Sending...", or a transport
/// error, which can run to several hundred characters) and the badges after it ("143 ms",
/// "1.2 KiB"). They are returned apart because the header strip truncates the first and
/// keeps the others against the right edge.
fn response_summary(tab: &crate::repeater::RepeaterTab) -> (String, Vec<String>) {
    if tab.status_text.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut badges = Vec::new();
    if !tab.waiting {
        if let Some(ms) = tab.response_time_ms {
            badges.push(format!("{ms} ms"));
        }
        if let Some(b) = tab.response_bytes {
            badges.push(editor::human_size(b));
        }
    }
    (tab.status_text.clone(), badges)
}

/// What a click in the tab strip asks for (applied after drawing it).
enum TabAction {
    Select(usize),
    New,
    Close(usize),
    CloseOthers(usize),
    Duplicate(usize),
    Rename(usize),
    SetGroup(usize, Option<String>),
    Compare(usize, usize),
}

/// The tab strip: one button per tab (active highlighted, "…" while sending, optional group tag),
/// scrolling sideways when they don't fit, and "+" for a new tab. Middle-click closes a tab;
/// right-click has Rename, Duplicate, Group, Send group, Compare response with..., Close and Close others.
fn repeater_tab_strip(app: &mut App, ui: &mut Ui, p: &Palette, send_group: &mut Option<(String, crate::repeater::GroupSendMode)>) {
    let mut action = None;
    let active = app.active_repeater_tab;
    let existing_groups = app.repeater_groups();
    let prev_active_id = egui::Id::new("rep_prev_active_tab");
    let prev_active: Option<usize> = ui.ctx().data(|d| d.get_temp(prev_active_id));
    let active_changed = prev_active != Some(active);
    ui.ctx().data_mut(|d| d.insert_temp(prev_active_id, active));
    ui.horizontal(|ui| {
        let seg_font = FontId::proportional(theme::FONT_CAPTION);
        let http_w = ui.painter().layout_no_wrap("HTTP".to_string(), seg_font.clone(), p.text).size().x + 20.0;
        let ws_w = ui.painter().layout_no_wrap("WebSocket".to_string(), seg_font, p.text).size().x + 20.0;
        let plus_w = 34.0;
        let reserved_w = http_w + ws_w + plus_w + 18.0;
        let room = (ui.available_width() - reserved_w).max(60.0);
        egui::ScrollArea::horizontal().id_salt("rep_tab_strip").max_width(room).auto_shrink([true, true]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (i, t) in app.project.repeater_tabs.iter().enumerate() {
                    // renaming: an inline field in the tab's place
                    if let Some((id, name)) = app.project.rep_renaming.as_mut().filter(|(id, _)| *id == t.id) {
                        let r = ui.add(egui::TextEdit::singleline(name).id_salt(("rep_rename", *id)).desired_width(90.0));
                        if !r.has_focus() && !r.lost_focus() {
                            r.request_focus();
                        }
                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            app.project.rep_renaming = None;
                        } else if r.lost_focus() {
                            action = Some(TabAction::Rename(i));
                        }
                        continue;
                    }
                    // assigning a new group inline
                    if let Some((id, grp)) = app.project.rep_grouping.as_mut().filter(|(id, _)| *id == t.id) {
                        let r = ui.add(egui::TextEdit::singleline(grp).id_salt(("rep_group", *id)).hint_text("Group name").desired_width(100.0));
                        if !r.has_focus() && !r.lost_focus() {
                            r.request_focus();
                        }
                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            app.project.rep_grouping = None;
                        } else if r.lost_focus() {
                            let chosen = grp.clone();
                            app.project.rep_grouping = None;
                            action = Some(TabAction::SetGroup(i, Some(chosen)));
                        }
                        continue;
                    }
                    let base_label = match &t.group {
                        Some(g) => format!("[{g}] {}", t.title),
                        None => t.title.clone(),
                    };
                    let label = if t.waiting { format!("{base_label} …") } else { base_label };
                    let is_act = i == active;
                    let group_col = t.group.as_ref().map(|g| {
                        let raw = theme::HIGHLIGHTS[App::repeater_group_color_idx(g)].1;
                        theme::highlight_border(p, raw)
                    });
                    let border_col = group_col.unwrap_or(p.border_subtle);
                    let hover = match (&t.group, t.url.is_empty()) {
                        (Some(g), true) => format!("Group: {g} (empty tab)"),
                        (Some(g), false) => format!("Group: {g} · {} {}", t.method, t.url),
                        (None, true) => "Empty tab".to_string(),
                        (None, false) => format!("{} {}", t.method, t.url),
                    };
                    let status_dot = if t.waiting {
                        Some(p.accent)
                    } else if !t.status_text.is_empty() {
                        Some(crate::ui_core::status_color(p, &t.status_text))
                    } else {
                        None
                    };
                    let can_close = app.project.repeater_tabs.len() > 1;
                    let pill_fill = if is_act { p.selection } else { p.header };
                    let pill_frame = egui::Frame::new()
                        .fill(pill_fill)
                        .stroke(Stroke::new(if t.group.is_some() && !is_act { 1.5_f32 } else { 1.0_f32 }, border_col))
                        .corner_radius(egui::CornerRadius::same(p.corner))
                        .inner_margin(egui::Margin { left: 6, right: if can_close { 3 } else { 6 }, top: 2, bottom: 2 });
                    let frame_resp = pill_frame.show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if let Some(dc) = status_dot {
                                let (dr, _) = ui.allocate_exact_size(egui::vec2(7.0, 14.0), egui::Sense::hover());
                                ui.painter().circle_filled(dr.center(), 3.0, dc);
                            }
                            let btn = ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(label)
                                            .size(theme::FONT_UI)
                                            .color(if is_act { p.selection_text } else { p.text }),
                                    )
                                    .frame(false)
                                    .min_size(egui::vec2(18.0, theme::TOOLBAR_H - 6.0)),
                                )
                                .on_hover_text(hover);
                            if can_close && theme::close_button_sized(ui, p, 14.0, "Close tab").clicked() {
                                action = Some(TabAction::Close(i));
                            }
                            btn
                        })
                        .inner
                    });
                    if is_act {
                        let fr = frame_resp.response.rect;
                        let bar = egui::Rect::from_min_max(egui::pos2(fr.left(), fr.bottom() - 2.0), fr.right_bottom());
                        ui.painter().rect_filled(bar, 0.0, p.accent);
                    }
                    let r = frame_resp.inner;
                    if is_act && active_changed {
                        r.scroll_to_me(None);
                    }
                    if r.clicked() {
                        action = Some(TabAction::Select(i));
                    }
                    if r.middle_clicked() {
                        action = Some(TabAction::Close(i));
                    }
                    r.context_menu(|ui| {
                        if theme::context_menu_item(ui, p, "Rename", None, true).clicked() {
                            app.project.rep_renaming = Some((t.id, t.title.clone()));
                            ui.close_menu();
                        }
                        if theme::context_menu_item(ui, p, "Duplicate", None, true).clicked() {
                            action = Some(TabAction::Duplicate(i));
                            ui.close_menu();
                        }
                        ui.menu_button("Group", |ui| {
                            for g in &existing_groups {
                                let checked = t.group.as_deref() == Some(g.as_str());
                                if theme::menu_check_item(ui, p, g, checked, None).clicked() {
                                    action = Some(TabAction::SetGroup(i, Some(g.clone())));
                                    ui.close_menu();
                                }
                            }
                            if !existing_groups.is_empty() {
                                ui.separator();
                            }
                            if theme::context_menu_item(ui, p, "New group…", None, true).clicked() {
                                app.project.rep_grouping = Some((t.id, t.group.clone().unwrap_or_default()));
                                ui.close_menu();
                            }
                            if t.group.is_some() && theme::context_menu_item(ui, p, "Remove from group", None, true).clicked() {
                                action = Some(TabAction::SetGroup(i, None));
                                ui.close_menu();
                            }
                        });
                        if let Some(g) = &t.group {
                            if theme::context_menu_item(ui, p, &format!("Send group \"{g}\" sequentially"), None, true).clicked() {
                                *send_group = Some((g.clone(), crate::repeater::GroupSendMode::Sequential));
                                ui.close_menu();
                            }
                            if theme::context_menu_item(ui, p, &format!("Send group \"{g}\" in parallel"), None, true).clicked() {
                                *send_group = Some((g.clone(), crate::repeater::GroupSendMode::Parallel));
                                ui.close_menu();
                            }
                        }
                        let others: Vec<(usize, &str)> = app.project.repeater_tabs.iter().enumerate()
                            .filter(|(j, o)| *j != i && o.response.is_some()).map(|(j, o)| (j, o.title.as_str())).collect();
                        let can = t.response.is_some() && !others.is_empty();
                        ui.add_enabled_ui(can, |ui| {
                            ui.menu_button("Compare response with…", |ui| {
                                for (j, title) in &others {
                                    if theme::context_menu_item(ui, p, &format!("Tab {title}"), None, true).clicked() {
                                        action = Some(TabAction::Compare(i, *j));
                                        ui.close_menu();
                                    }
                                }
                            });
                        }).response.on_disabled_hover_text("Both tabs need a response: send their requests first");
                        ui.separator();
                        if theme::context_menu_item(ui, p, "Close", None, true).clicked() {
                            action = Some(TabAction::Close(i));
                            ui.close_menu();
                        }
                        if theme::context_menu_item(ui, p, "Close others", None, app.project.repeater_tabs.len() > 1).clicked() {
                            action = Some(TabAction::CloseOthers(i));
                            ui.close_menu();
                        }
                    });
                }
            });
        });
        if theme::plain_button(ui, p, "+", true).on_hover_text("New tab").clicked() {
            action = Some(TabAction::New);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let mut mode_idx = u8::from(app.rep_ws_mode);
            theme::segmented(ui, p, &["HTTP", "WebSocket"], &mut mode_idx);
            app.rep_ws_mode = mode_idx == 1;
        });
    });
    match action {
        Some(TabAction::Select(i)) => app.active_repeater_tab = i,
        Some(TabAction::New) => { app.add_blank_repeater_tab(); }
        Some(TabAction::Close(i)) => app.close_repeater_tab(i),
        Some(TabAction::CloseOthers(i)) => app.close_other_repeater_tabs(i),
        Some(TabAction::Duplicate(i)) => app.duplicate_repeater_tab(i),
        Some(TabAction::Rename(i)) => {
            if let Some((_, name)) = app.rep_renaming.take() {
                app.rename_repeater_tab(i, &name);
            }
        }
        Some(TabAction::SetGroup(i, g)) => app.set_repeater_tab_group(i, g),
        Some(TabAction::Compare(a, b)) => { app.compare_repeater_responses(a, b); }
        None => {}
    }
}

/// Keep the address bar and the raw request pointing at the same place. Editing the URL
/// rewrites the Host header and request-line path; editing the request line rewrites the URL's
/// path. Editing the Host header moves the URL only while the bar names no real host (empty,
/// or the untouched example): once it does, the bar is where the connection goes and the
/// Host header is free to say something else. Only one side changes per frame, so they can't
/// fight.
pub(super) fn sync_repeater_target(tab: &mut crate::repeater::RepeaterTab, url_before: &str, request_before: &str) {
    if tab.url != url_before {
        let (scheme, authority, path) = actions::url_parts(&tab.url);
        if !authority.is_empty() {
            let host = actions::host_header_value(&scheme, &authority);
            let request = actions::set_host_header(&tab.request, &host);
            tab.request = actions::set_request_target(&request, &path);
        }
    } else if tab.request != request_before {
        // the bar keeps its host when it names one; `repeater_target` falls back to the Host
        // header when it does not
        tab.url = actions::repeater_target(&tab.request, &tab.url);
    }
}

/// WebSocket Replay & WebSocket Iterator screen inside Repeater (C12).
fn ws_repeater(app: &mut App, ui: &mut Ui, p: &Palette) {
    // Connection bar
    ui.horizontal(|ui| {
        ui.label(RichText::new("URL").color(p.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let status_col = if app.ws_rep_connected {
                p.success
            } else if app.ws_rep_connecting {
                p.warning
            } else {
                p.disabled
            };
            let short_status = if app.ws_rep_status.chars().count() > 34 {
                format!("{}…", app.ws_rep_status.chars().take(33).collect::<String>())
            } else {
                app.ws_rep_status.clone()
            };
            theme::status_badge(ui, p, &short_status, status_col).on_hover_text(&app.ws_rep_status);
            if app.ws_rep_connected || app.ws_rep_connecting {
                if theme::plain_button(ui, p, "Disconnect", true).clicked() {
                    actions::ws_replay_disconnect(app);
                }
            } else if theme::action_button(ui, p, "Connect", !app.ws_rep_url.trim().is_empty(), egui::vec2(86.0, theme::CONTROL_H)).clicked() {
                actions::ws_replay_connect(app);
            }
            let room = (ui.available_width() - 8.0).max(100.0);
            ui.add(
                egui::TextEdit::singleline(&mut app.ws_rep_url)
                    .id_salt("ws_rep_url")
                    .hint_text("ws://127.0.0.1:8080/ws or wss://target.example/ws")
                    .desired_width(room),
            );
        });
    });
    ui.add_space(4.0);
    egui::CollapsingHeader::new(RichText::new("Handshake headers (Origin, Cookie, Authorization…)").size(theme::FONT_CAPTION).color(p.disabled))
        .id_salt("ws_rep_headers_hdr")
        .default_open(false)
        .show(ui, |ui| {
            theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("ws_rep_headers_scroll").max_height(84.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut app.ws_rep_headers)
                            .id_salt("ws_rep_headers")
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(FontId::monospace(theme::FONT_CODE))
                            .frame(false)
                            .hint_text("Origin: https://target.example\nCookie: session=abc"),
                    );
                });
            });
        });
    ui.add_space(6.0);

    // Right panel: WebSocket Iterator (run input iteration sets over §...§ in the message draft)
    let avail_w = ui.available_width().max(0.0);
    let iter_range = theme::panel_width_range(avail_w, 220.0, 420.0, 0.45, 260.0);
    egui::SidePanel::right("ws_iterator_panel")
        .resizable(true)
        .default_width(300.0_f32.clamp(*iter_range.start(), *iter_range.end()))
        .width_range(iter_range)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::same(10)))
        .show_separator_line(true)
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("ws_iter_scroll").auto_shrink([false, false]).show(ui, |ui| {
                ui.label(bold("WebSocket Iterator", theme::FONT_TITLE).color(p.strong));
                ui.label(RichText::new("Wrap values in §...§ in the message composer below, then iterate over the live connection.").size(theme::FONT_CAPTION).color(p.disabled));
                ui.add_space(6.0);
                let pos = intruder::count_positions(&app.ws_rep_draft);
                ui.label(RichText::new(intruder::positions_label(pos)).size(theme::FONT_CAPTION).monospace().color(p.text));
                ui.add_space(4.0);
                if input_source_picker(ui, p, &mut app.project.ws_iter_source, &app.global.settings.scripts, "ws_iter") {
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut app.project.ws_iter_list)
                                .id_salt("ws_iter_list")
                                .desired_rows(5)
                                .desired_width(f32::INFINITY)
                                .font(FontId::monospace(theme::FONT_CODE))
                                .frame(false)
                                .hint_text("One value per line"),
                        );
                    });
                    ui.add_space(4.0);
                    payload_controls(ui, p, &mut app.project.ws_iter_list, &mut app.project.ws_iter_msg, "ws_iter");
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Delay").size(theme::FONT_CAPTION).color(p.disabled));
                    ui.add(egui::DragValue::new(&mut app.ws_iter_delay_ms).range(0..=10_000).suffix(" ms"));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let can_run = app.ws_rep_connected && !app.ws_iter_running && pos > 0;
                    if theme::action_button(ui, p, "Run over WS", can_run, egui::vec2(104.0, theme::CONTROL_H)).clicked() {
                        actions::ws_iterator_start(app);
                    }
                    if app.ws_iter_running && theme::plain_button(ui, p, "Stop", true).clicked() {
                        app.ws_iter_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                });
                if app.ws_iter_running || app.ws_iter_total > 0 {
                    ui.add_space(4.0);
                    let frac = if app.ws_iter_total == 0 { 0.0 } else { app.ws_iter_sent as f32 / app.ws_iter_total as f32 };
                    ui.add(egui::ProgressBar::new(frac).text(format!("{} / {}", app.ws_iter_sent, app.ws_iter_total)).animate(app.ws_iter_running));
                }
                if !app.ws_iter_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(&app.ws_iter_msg).size(theme::FONT_CAPTION).color(p.warning));
                }
            });
        });

    // Bottom composer panel
    let avail_h = ui.available_height().max(0.0);
    let max_comp = (avail_h - 100.0).max(90.0);
    egui::TopBottomPanel::bottom("ws_rep_composer")
        .resizable(true)
        .default_height(150.0)
        .height_range(90.0_f32.min(max_comp)..=max_comp)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, right: 6, ..Default::default() }))
        .show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold("Message composer", theme::FONT_UI).color(p.strong));
                let mut bin_idx = u8::from(app.ws_rep_binary);
                theme::segmented(ui, p, &["Text", "Binary (hex)"], &mut bin_idx);
                app.ws_rep_binary = bin_idx == 1;
                if theme::plain_button(ui, p, "Clear §", app.ws_rep_draft.contains('§')).clicked() {
                    app.ws_rep_draft = app.ws_rep_draft.replace('§', "");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let hex_err = if app.ws_rep_binary && !app.ws_rep_draft.is_empty() {
                        actions::ws_replay_hex_error(&app.ws_rep_draft)
                    } else {
                        None
                    };
                    let can_send = actions::ws_replay_can_send(app);
                    let disabled_tip = if !app.ws_rep_connected {
                        "Connect WebSocket first"
                    } else if app.ws_rep_draft.is_empty() {
                        "Enter a message first"
                    } else if let Some(ref err) = hex_err {
                        err.as_str()
                    } else {
                        "Cannot send"
                    };
                    if theme::action_button(ui, p, "Send", can_send, egui::vec2(72.0, theme::CONTROL_H))
                        .on_disabled_hover_text(disabled_tip)
                        .clicked()
                    {
                        actions::ws_replay_send_draft(app);
                    }
                    if let Some(err) = hex_err {
                        ui.label(RichText::new(err).size(theme::FONT_CAPTION).color(p.error));
                    }
                });
            });
            ui.add_space(4.0);
            // Bound the editor in an auto_shrink([false, false]) scroll area so the bottom panel
            // keeps the exact height it was dragged to without content-driven drift.
            egui::ScrollArea::vertical()
                .id_salt("ws_rep_composer_scroll")
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let h = (ui.available_height() - 2.0).max(0.0);
                    if h > 8.0 {
                        let _ = editor::message_editor(ui, p, "ws_rep_draft", &mut app.ws_rep_draft, true, true, h);
                    }
                });
        });

    // Center: live WebSocket Replay message log
    egui::CentralPanel::default()
        .frame(egui::Frame::new().inner_margin(egui::Margin { right: 6, ..Default::default() }))
        .show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold(format!("Messages ({})", app.ws_rep_messages.len()), theme::FONT_UI).color(p.strong));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::plain_button(ui, p, "Clear log", !app.ws_rep_messages.is_empty()).clicked() {
                        app.ws_rep_messages.clear();
                        app.ws_rep_sel = None;
                    }
                });
            });
            ui.add_space(4.0);
            let mut load_draft: Option<(String, bool)> = None;
            let mut clicked = None;
            let mut clear_sel = false;
            let selected_msg = app.ws_rep_sel.and_then(|id| app.ws_rep_messages.iter().find(|m| m.id == id).cloned());
            if let Some(m) = &selected_msg {
                let avail_c = ui.available_height().max(0.0);
                let max_prev = (avail_c * 0.45).max(80.0);
                egui::TopBottomPanel::bottom("ws_rep_preview")
                    .resizable(true)
                    .default_height(110.0_f32.min(max_prev))
                    .height_range(70.0_f32.min(max_prev)..=max_prev)
                    .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 4, ..Default::default() }))
                    .show_inside(ui, |ui| {
                        ui.set_min_height(ui.max_rect().height());
                        ui.horizontal(|ui| {
                            ui.label(bold(format!("Frame #{} ({}, {} B)", m.id, m.opcode.label(), m.length), theme::FONT_CAPTION).color(p.strong));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::compact_button(ui, p, "×", true).on_hover_text("Close preview").clicked() {
                                    clear_sel = true;
                                }
                                if theme::compact_button(ui, p, "Copy", true).clicked() {
                                    ui.ctx().copy_text(m.payload.clone());
                                }
                                if theme::compact_button(ui, p, "Load in composer", true).clicked() {
                                    let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                                    load_draft = Some((m.payload.clone(), is_bin));
                                }
                            });
                        });
                        ui.add_space(2.0);
                        let ph = (ui.available_height() - 2.0).max(0.0);
                        if ph > 8.0 {
                            let _ = editor::message_view(ui, p, "ws_rep_sel_payload", &m.payload, ph);
                        }
                    });
            }
            const WS_REP_COLS: [(f32, f32); 6] = [(48.0, 0.0), (70.0, 0.0), (84.0, 0.0), (74.0, 0.0), (62.0, 0.0), (180.0, 1.0)];
            let table_h = (ui.available_height() - 2.0).max(60.0);
            theme::fitted_table(ui, p, "ws_rep_table", table_h, &WS_REP_COLS, |ui, w| {
                theme::table_header(ui, p, &[("#", w[0]), ("Time", w[1]), ("Direction", w[2]), ("Opcode", w[3]), ("Length", w[4]), ("Payload", w[5])]);
                if app.ws_rep_messages.is_empty() {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                        ui.label(RichText::new("Connect to a WebSocket endpoint and send messages to see traffic here.").size(theme::FONT_UI).color(p.disabled));
                    });
                    return;
                }
                let sel = app.ws_rep_sel;
                egui::ScrollArea::vertical().id_salt("ws_rep_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, app.ws_rep_messages.len(), |ui, range| {
                    for (i, m) in app.ws_rep_messages.iter().enumerate().skip(range.start).take(range.len()) {
                        let is_sel = sel == Some(m.id);
                        let dir_col = match m.direction {
                            crate::websocket::Direction::ClientToServer => p.post,
                            crate::websocket::Direction::ServerToClient => p.get,
                        };
                        let preview: String = if m.note.is_empty() {
                            m.payload.lines().next().unwrap_or("").chars().take(180).collect()
                        } else {
                            format!("[{}] {}", m.note, m.payload.lines().next().unwrap_or("").chars().take(140).collect::<String>())
                        };
                        let cells = [
                            (m.id.to_string(), w[0], None),
                            (crate::history::time_of_day(m.time_ms), w[1], if is_sel { None } else { Some(p.disabled) }),
                            (m.direction.label().to_string(), w[2], Some(dir_col)),
                            (m.opcode.label(), w[3], None),
                            (m.length.to_string(), w[4], None),
                            (preview, w[5], None),
                        ];
                        let row = theme::table_row(ui, p, &cells, is_sel, i % 2 == 1);
                        if row.clicked() {
                            clicked = Some(m.id);
                        }
                        if row.double_clicked() {
                            let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                            load_draft = Some((m.payload.clone(), is_bin));
                        }
                        row.context_menu(|ui| {
                            if theme::context_menu_item(ui, p, "Load into composer", None, true).clicked() {
                                let is_bin = matches!(m.opcode, crate::websocket::Opcode::Binary | crate::websocket::Opcode::Reserved(_));
                                load_draft = Some((m.payload.clone(), is_bin));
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
            if clear_sel {
                app.ws_rep_sel = None;
            } else if let Some(id) = clicked {
                app.ws_rep_sel = if app.ws_rep_sel == Some(id) { None } else { Some(id) };
            }
            if let Some((payload, is_bin)) = load_draft {
                app.ws_rep_draft = payload;
                app.ws_rep_binary = is_bin;
            }
        });
}

