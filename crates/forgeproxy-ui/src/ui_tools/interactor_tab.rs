use super::*;

// ---- Interactor (picture-18) ------------------------------------------
/// What the interactions table shows about each interaction, and how wide each column is.
/// Payload and Comment take the room left over; the rest hold what they hold.
const INTERACTOR_COLS: [(f32, f32); 7] =
    [(46.0, 0.0), (162.0, 0.0), (78.0, 0.0), (240.0, 1.0), (120.0, 0.0), (128.0, 0.0), (190.0, 1.0)];

/// What a right-click on a row asked for, named by the interaction's stable id and carried
/// out once the table has finished drawing -- a row cannot be removed from inside the loop
/// that is still walking the rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InteractorRowAction {
    Remove(usize),
    Repeater(usize),
    Organizer(usize),
    Decoder(usize),
}

/// The `Time` cell's text: an ISO-8601 timestamp cut down to the date, the time and
/// milliseconds, which is what the column has room for. A relay may send anything from whole
/// seconds to nanoseconds, so the fraction is always written as exactly three digits and the
/// zone is left off -- a relay reports in UTC, and the full string is still there to be read
/// in the Details pane and to sort by.
///
/// Anything that is not shaped like an ISO-8601 timestamp is passed through exactly as it
/// arrived, rather than mangled into something that only looks like one.
pub(super) fn interactor_time_text(raw: &str) -> String {
    let s = raw.trim();
    let b = s.as_bytes();
    // `YYYY-MM-DD?HH:MM:SS` is the shortest thing worth reformatting, where the separator is
    // the `T` of ISO-8601 or the space some relays write in its place
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let shaped = b.len() >= 19
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && matches!(b[10], b'T' | b't' | b' ')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    if !shaped {
        return s.to_string();
    }
    // a fraction of a second, however many places the relay gave it: ".5" is 500ms, and
    // anything finer than a millisecond is simply not shown
    let mut millis = *b"000";
    if b.len() > 19 && b[19] == b'.' {
        for (i, place) in millis.iter_mut().enumerate() {
            match b.get(20 + i) {
                Some(d) if d.is_ascii_digit() => *place = *d,
                _ => break,
            }
        }
    }
    // every byte read above was checked, so these are char boundaries
    format!("{} {}.{}", &s[0..10], &s[11..19], String::from_utf8_lossy(&millis))
}

/// How a row announces itself, which is also how a test finds it.
fn interactor_row_label(hit: &crate::interactor::InteractorInteraction) -> String {
    format!("Interaction #{} ({} {})", hit.id, hit.interaction_type, hit.payload)
}

#[derive(Clone, PartialEq, Eq)]
struct InteractorRowsCacheKey {
    project_epoch: u64,
    interactions_len: usize,
    last_id: Option<usize>,
    comments_hash: u64,
    session_sig: (Option<String>, usize),
    protocol: Option<String>,
    search: String,
    sort_col: Option<crate::interactor::InteractorSortColumn>,
    sort_asc: bool,
}

#[derive(Clone)]
struct InteractorRowsCache {
    key: InteractorRowsCacheKey,
    rows: std::sync::Arc<Vec<usize>>,
    rebuilds: u64,
}

#[cfg(test)]
pub(crate) fn interactor_rows_cache_rebuilds(ctx: &egui::Context) -> u64 {
    ctx.data(|d| d.get_temp::<InteractorRowsCache>(egui::Id::new("interactor_rows_cache")))
        .map_or(0, |c| c.rebuilds)
}

pub fn interactor(app: &mut App, ui: &mut Ui, p: &Palette) {
    // the poll timer belongs to this tab: it runs while the tab is drawing and no longer
    actions::interactor_auto_poll_tick(app, ui.ctx());
    // a protocol filter whose protocol is no longer here would leave the table showing
    // nothing at all, so it is dropped before any of it is measured or drawn
    app.project.interactor_view.reconcile(&app.project.interactor_interactions);

    let mut action = None;
    theme::section_title(ui, p, "Interactor",
        "Test whether an application can be made to contact an external service via DNS, HTTP, or SMTP. \
         Put a payload in a request; if the target looks it up, the interaction shows below.");
    ui.add_space(8.0);
    interactor_toolbar(app, ui, p);
    ui.add_space(5.0);
    let cache_id = egui::Id::new("interactor_rows_cache");
    let comments_hash = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for hit in &app.interactor_interactions {
            hit.comment.hash(&mut h);
        }
        h.finish()
    };
    let key = InteractorRowsCacheKey {
        project_epoch: app.global.project_epoch,
        interactions_len: app.interactor_interactions.len(),
        last_id: app.interactor_interactions.last().map(|h| h.id),
        comments_hash,
        session_sig: (
            app.interactor_session.as_ref().map(|s| s.correlation_id.clone()),
            app.interactor_session.as_ref().map_or(0, |s| s.payloads.len()),
        ),
        protocol: app.interactor_view.protocol.clone(),
        search: app.interactor_view.search.clone(),
        sort_col: app.interactor_view.sort_column,
        sort_asc: app.interactor_view.sort_ascending,
    };
    let rows: std::sync::Arc<Vec<usize>> = if let Some(hit) = ui
        .ctx()
        .data(|d| d.get_temp::<InteractorRowsCache>(cache_id))
        .filter(|c| c.key == key)
    {
        hit.rows
    } else {
        let built = std::sync::Arc::new(crate::interactor::rows(
            &app.interactor_interactions,
            app.interactor_session.as_ref(),
            &app.interactor_view,
        ));
        let prev_rebuilds = ui
            .ctx()
            .data(|d| d.get_temp::<InteractorRowsCache>(cache_id))
            .map_or(0, |c| c.rebuilds);
        ui.ctx().data_mut(|d| {
            d.insert_temp(
                cache_id,
                InteractorRowsCache {
                    key,
                    rows: std::sync::Arc::clone(&built),
                    rebuilds: prev_rebuilds.saturating_add(1),
                },
            );
        });
        built
    };
    interactor_filter_bar(app, ui, p, rows.len());
    ui.add_space(6.0);
    if app.interactor_interactions.is_empty() {
        let _ = theme::empty_state(ui, p, EmptyIcon::Radar, "No interactions",
            "Generate a payload with \"Copy to clipboard\", use it in a request, then poll for DNS, HTTP, or SMTP interactions.", None);
        return;
    }
    // The pane is registered after the bars above and before the table, so the height
    // it may be dragged to is measured from the room those bars left rather than from
    // the whole tab -- otherwise the clamp meant to keep a table's worth of space
    // above it reserves room the bars have already taken, and dragging up far enough
    // leaves no table at all. The traffic tables place theirs the same way.
    interactor_detail_pane(app, ui, p);
    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        interactor_table(app, ui, p, &rows, &mut action);
    });
    interactor_keyboard_navigation(app, ui, &rows);
    if let Some(action) = action {
        interactor_apply(app, action);
    }
}

/// Row one: payload generation and polling; row two: relay server, token and session state.
fn interactor_toolbar(app: &mut App, ui: &mut Ui, p: &Palette) {
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, p, "Copy to clipboard").clicked() {
            if app.interactor_server.trim().is_empty() {
                // nothing to collect against without a relay, and nothing is sent until one is named
                app.interactor_msg = "Enter an Interactor server address first.".into();
            } else {
                let with_server = app.interactor_with_server;
                let custom = app.interactor_custom.clone();
                let payload = actions::interactor_session(app).new_payload(&custom, with_server);
                ui.ctx().copy_text(payload.clone());
                app.interactor_msg = format!("Copied {payload}");
                app.interactor_payloads.push(payload);
                // the relay has to know the session before it can collect anything for it,
                // and the key that makes that possible takes a moment to generate
                actions::register_interactor(app);
            }
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new("Custom data:").size(theme::FONT_UI).color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut app.interactor_custom)
                    .desired_width(118.0)
                    .char_limit(crate::interactor::CUSTOM_DATA_MAX)
                    .hint_text("Tag"),
            )
            .on_hover_text("Included in the payload hostname");
        });
        ui.checkbox(&mut app.interactor_with_server, "Include server location");
        if theme::plain_button(ui, p, "Poll now", !app.interactor_polling).clicked() {
            actions::poll_interactor(app);
        }
        if theme::pill(ui, p, "Auto-poll", app.interactor_auto_poll)
            .on_hover_text(format!("Poll every {}s while open", app.global.settings.interactor_poll_secs.max(1)))
            .clicked()
        {
            if app.interactor_auto_poll {
                app.interactor_auto_poll = false;
                app.interactor_last_poll = None;
            } else if app.interactor_server.trim().is_empty() {
                app.interactor_msg = "Enter an Interactor server address first.".into();
            } else {
                app.interactor_auto_poll = true;
                app.interactor_last_poll = None;
            }
        }
        if theme::plain_button(ui, p, "Clear", !app.interactor_interactions.is_empty())
            .on_hover_text("Clear recorded interactions")
            .clicked()
        {
            app.interactor_interactions.clear();
            app.interactor_sel = None;
            app.project.interactor_view.reconcile(&app.project.interactor_interactions);
            app.interactor_msg = "Interactions cleared.".into();
        }
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new("Server:").size(theme::FONT_UI).color(p.text));
            let server = ui.add(
                egui::TextEdit::singleline(&mut app.interactor_server)
                    .desired_width(180.0)
                    .hint_text("oast.pro or custom relay"),
            );
            if server.changed() {
                let prev = app.interactor_session.take();
                actions::deregister_interactor_bg(app, prev);
                app.interactor_registering = false;
            }
        });
        theme::menu_button(ui, p, "interactor_relays", "Interactsh", |ui| {
            let mut pick_server: Option<String> = None;
            ui.label(RichText::new("Public Interactsh relays").size(theme::FONT_CAPTION).color(p.disabled));
            if ui.button("Auto-fallback (all public relays)").clicked() {
                pick_server = Some(crate::interactor::PUBLIC_FALLBACK_LIST.to_string());
                theme::close_bar_popup(ui);
            }
            for srv in crate::interactor::PUBLIC_SERVERS {
                if ui.button(srv).clicked() {
                    pick_server = Some(srv.to_string());
                    theme::close_bar_popup(ui);
                }
            }
            ui.separator();
            if ui.button("Self-host interactsh-server…").clicked() {
                if app.interactor_self_host_token.is_empty() {
                    app.interactor_self_host_token = crate::interactor::generate_server_token();
                }
                if app.interactor_self_host_domain.is_empty() && !app.interactor_server.trim().is_empty() {
                    let first = crate::interactor::candidate_servers(&app.interactor_server)
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    if !crate::interactor::PUBLIC_SERVERS.contains(&crate::interactor::server_host(&first)) {
                        app.interactor_self_host_domain = crate::interactor::server_host(&first).to_string();
                    }
                }
                // Refresh cached binary detection once when opening the modal rather than every frame.
                ui.ctx().data_mut(|d| {
                    d.remove::<Option<std::path::PathBuf>>(egui::Id::new("interactor_detected_bin"));
                    d.remove::<String>(egui::Id::new("interactor_self_host_copied"));
                });
                app.show_interactor_self_host = true;
                theme::close_bar_popup(ui);
            }
            if ui.add_enabled(!app.interactor_server.trim().is_empty(), egui::Button::new("New session (deregister & reconnect)")).clicked() {
                let prev = app.interactor_session.take();
                actions::deregister_interactor_bg(app, prev);
                app.interactor_registering = false;
                actions::register_interactor(app);
                app.interactor_msg = "Starting a fresh Interactsh session…".into();
                theme::close_bar_popup(ui);
            }
            if let Some(srv) = pick_server {
                let prev = app.interactor_session.take();
                actions::deregister_interactor_bg(app, prev);
                app.interactor_server = srv;
                app.interactor_registering = false;
                app.interactor_msg = format!("Selected relay {}.", app.interactor_server);
            }
        })
        .on_hover_text("Choose a public Interactsh relay, configure self-hosting, or rotate the session");
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new("Token:").size(theme::FONT_UI).color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut app.interactor_token)
                    .desired_width(120.0)
                    .password(true)
                    .hint_text("Optional token"),
            )
            .on_hover_text("Server token for private Interactsh relays (supports both raw token and Bearer schemes)");
        });
        interactor_session_badge(app, ui, p);
    });
    if app.show_interactor_self_host {
        interactor_self_host_modal(app, ui, p);
    }
    if !app.interactor_msg.is_empty() {
        let is_err = app.interactor_msg.starts_with("Poll failed:")
            || app.interactor_msg.starts_with("Registration failed:")
            || app.interactor_msg.starts_with("Enter a")
            || app.interactor_msg.starts_with("Custom data");
        let col = if is_err { p.error } else { p.disabled };
        ui.add_space(3.0);
        ui.add(egui::Label::new(RichText::new(&app.interactor_msg).size(theme::FONT_CAPTION).color(col)).wrap());
    }
}

/// Self-hosted upstream `interactsh-server` setup helper modal.
fn interactor_self_host_modal(app: &mut App, ui: &mut Ui, p: &Palette) {
    let mut close = false;
    let mut apply = false;
    let bin_cache_id = egui::Id::new("interactor_detected_bin");
    let copied_id = egui::Id::new("interactor_self_host_copied");
    let detected: Option<std::path::PathBuf> = match ui.ctx().data(|d| d.get_temp::<Option<std::path::PathBuf>>(bin_cache_id)) {
        Some(cached) => cached,
        None => {
            let found = crate::interactor::find_interactsh_server();
            ui.ctx().data_mut(|d| d.insert_temp(bin_cache_id, found.clone()));
            found
        }
    };
    let copied_msg: String = ui.ctx().data(|d| d.get_temp(copied_id)).unwrap_or_default();
    let modal = egui::Modal::new(egui::Id::new("interactor_self_host_modal")).show(ui.ctx(), |ui| {
        let modal_w = theme::modal_width(ui.ctx(), 520.0);
        ui.set_width(modal_w);
        ui.label(bold("Self-host Interactsh Server", theme::FONT_TITLE).color(p.strong));
        ui.add_space(4.0);
        let max_body_h = (ui.ctx().screen_rect().height() - 140.0).clamp(180.0, 520.0);
        egui::ScrollArea::vertical().id_salt("interactor_self_host_scroll").max_height(max_body_h).auto_shrink([false, true]).show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Run upstream interactsh-server on a host with a domain and ports 53/80/443, then connect ForgeProxy using the same domain and token.",
                    )
                    .size(theme::FONT_CAPTION)
                    .color(p.disabled),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            let field_w = (modal_w - 190.0).clamp(140.0, 280.0);
            egui::Grid::new("interactor_self_host_grid").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                theme::grid_label(ui, p, "Domain:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.interactor_self_host_domain)
                        .desired_width(field_w)
                        .hint_text("oast.example.com"),
                );
                ui.end_row();
                theme::grid_label(ui, p, "Token:");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.interactor_self_host_token)
                            .desired_width(field_w)
                            .font(FontId::monospace(theme::FONT_CODE))
                            .hint_text("Secret token"),
                    );
                    if theme::plain_button(ui, p, "Regenerate", true).clicked() {
                        app.interactor_self_host_token = crate::interactor::generate_server_token();
                    }
                });
                ui.end_row();
            });
            let (bin_cmd, docker_cmd) =
                crate::interactor::self_host_commands(&app.interactor_self_host_domain, &app.interactor_self_host_token);
            ui.add_space(8.0);
            let status_text = match &detected {
                Some(path) => format!("Local binary detected: {}", path.display()),
                None => "Local binary not found on PATH (install with `go install github.com/projectdiscovery/interactsh/cmd/interactsh-server@latest` or use Docker below).".to_string(),
            };
            ui.add(egui::Label::new(RichText::new(status_text).size(theme::FONT_CAPTION).color(if detected.is_some() { p.success } else { p.disabled })).wrap());
            ui.add_space(6.0);
            for (label, cmd) in [("Binary command", &bin_cmd), ("Docker command", &docker_cmd)] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{label}:")).size(theme::FONT_CAPTION).color(p.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::plain_button(ui, p, "Copy", true).clicked() {
                            ui.ctx().copy_text(cmd.clone());
                            ui.ctx().data_mut(|d| d.insert_temp(copied_id, format!("Copied {label} to clipboard.")));
                        }
                    });
                });
                let mut ro = cmd.as_str();
                theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut ro)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(FontId::monospace(theme::FONT_CODE))
                            .frame(false),
                    );
                });
                ui.add_space(4.0);
            }
            if !copied_msg.is_empty() {
                ui.label(RichText::new(&copied_msg).size(theme::FONT_CAPTION).color(p.success));
            }
        });
        ui.add_space(6.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let can_apply = !app.interactor_self_host_domain.trim().is_empty();
            if theme::action_button(ui, p, "Use in ForgeProxy", can_apply, egui::vec2(140.0, theme::CONTROL_H)).clicked() {
                apply = true;
            }
            if theme::plain_button(ui, p, "Close", true).clicked() {
                close = true;
            }
        });
    });
    if modal.should_close() {
        close = true;
    }
    if apply {
        let prev = app.interactor_session.take();
        actions::deregister_interactor_bg(app, prev);
        app.interactor_server = crate::interactor::server_host(&app.interactor_self_host_domain).to_string();
        app.interactor_token = app.interactor_self_host_token.trim().to_string();
        app.interactor_registering = false;
        app.interactor_msg = format!("Configured self-hosted relay {}.", app.interactor_server);
        app.show_interactor_self_host = false;
    } else if close {
        app.show_interactor_self_host = false;
    }
}

/// Where the session stands, in the few words there is room for at the end of the row.
fn interactor_session_badge(app: &App, ui: &mut Ui, p: &Palette) {
    let (text, colour) = match (&app.interactor_session, app.interactor_registering) {
        (_, true) => ("Registering…".to_string(), p.warning),
        (Some(s), _) if s.registered => {
            let short: String = s.correlation_id.chars().take(8).collect();
            (format!("Session {short} on {}", crate::interactor::server_host(&s.server)), p.success)
        }
        _ => ("Not registered".to_string(), p.disabled),
    };
    theme::status_badge(ui, p, &text, colour);
}

/// Row two: one pill per protocol that actually came in, and the search box.
fn interactor_filter_bar(app: &mut App, ui: &mut Ui, p: &Palette, shown: usize) {
    let total = app.interactor_interactions.len();
    let counts: Vec<(String, usize)> = crate::interactor::protocols(&app.interactor_interactions)
        .into_iter()
        .map(|name| {
            let n = crate::interactor::protocol_count(&app.interactor_interactions, &name);
            (name, n)
        })
        .collect();
    let active = app.interactor_view.protocol.clone();
    let mut pick: Option<Option<String>> = None;
    let mut clear_search = false;
    ui.horizontal_wrapped(|ui| {
        if theme::pill(ui, p, &format!("All ({total})"), active.is_none()).clicked() {
            pick = Some(None);
        }
        for (name, count) in &counts {
            let on = active.as_deref() == Some(name.as_str());
            if theme::pill(ui, p, &format!("{name} ({count})"), on).clicked() {
                pick = Some(if on { None } else { Some(name.clone()) });
            }
        }
        ui.add_space(6.0);
        let search_w = ui.available_width().min(228.0).max(120.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.interactor_view.search)
                .desired_width(search_w)
                .hint_text("Filter payload, label, IP, or comment..."),
        );
        if !app.interactor_view.search.is_empty() && theme::plain_button(ui, p, "\u{00d7}", true).on_hover_text("Clear search").clicked() {
            clear_search = true;
        }
        if app.interactor_view.is_filtering() && total > 0 {
            ui.label(RichText::new(format!("Showing {shown} of {total}")).size(theme::FONT_CAPTION).color(p.accent));
        }
    });
    if let Some(protocol) = pick {
        app.interactor_view.protocol = protocol;
    }
    if clear_search {
        app.interactor_view.search.clear();
    }
}

/// The interactions, sorted and filtered as the bars above ask for.
fn interactor_table(app: &mut App, ui: &mut Ui, p: &Palette, rows: &[usize], action: &mut Option<InteractorRowAction>) {
    use crate::interactor::InteractorSortColumn as C;
    let height = ui.available_height().max(120.0);
    let sel = app.interactor_sel;
    let (sort_col, ascending) = (app.interactor_view.sort_column, app.interactor_view.sort_ascending);
    let mut sort_click = None;
    let mut clicked = None;
    theme::fitted_table(ui, p, "interactor_table", height, &INTERACTOR_COLS, |ui, w| {
        let cols: &[(&str, f32, C)] = &[
            ("#", w[0], C::Index),
            ("Time", w[1], C::Time),
            ("Type", w[2], C::Type),
            ("Payload", w[3], C::Payload),
            ("Label", w[4], C::Label),
            ("Source IP", w[5], C::SourceIp),
            ("Comment", w[6], C::Comment),
        ];
        if let Some(col) = theme::sort_header(ui, p, cols, sort_col, ascending) {
            sort_click = Some(col);
        }
        if rows.is_empty() {
            egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                ui.label(RichText::new("No interaction matches the active filter.").size(theme::FONT_UI).color(p.disabled));
            });
            return;
        }
        egui::ScrollArea::vertical().id_salt("interactor_rows").auto_shrink([false, false]).show_rows(ui, theme::ROW_HEIGHT, rows.len(), |ui, range| {
            for (nth, &i) in rows.iter().enumerate().skip(range.start).take(range.len()) {
                let (hit_id, hit_ts, hit_type, hit_payload, hit_label, hit_ip, hit_comment, hit_row_lbl, hit_url, hit_req, hit_resp) = {
                    let hit = &app.project.interactor_interactions[i];
                    let session = app.project.interactor_session.as_ref();
                    let comment = if hit.comment.trim().is_empty() { hit.summary() } else { hit.comment.clone() };
                    (
                        hit.id,
                        interactor_time_text(&hit.timestamp),
                        hit.interaction_type.clone(),
                        hit.payload.clone(),
                        crate::interactor::label_of(session, hit),
                        hit.client_ip.clone(),
                        comment,
                        interactor_row_label(hit),
                        actions::interactor_interaction_url(hit),
                        hit.raw_request.clone(),
                        hit.raw_response.clone(),
                    )
                };
                let selected = sel == Some(hit_id);
                let (row, cells) =
                    theme::table_row_cells(ui, p, ("interactor_row", hit_id), w, theme::ROW_HEIGHT, selected, nth % 2 == 1, None);
                let fg = if selected { p.selection_text } else { p.text };
                theme::cell_text(ui, cells[0], &hit_id.to_string(), fg);
                theme::cell_text(ui, cells[1], &hit_ts, fg);
                theme::cell_text(ui, cells[2], &hit_type,
                    if selected { p.selection_text } else { crate::ui_core::protocol_color(p, &hit_type) });
                theme::cell_text(ui, cells[3], &hit_payload, fg);
                theme::cell_text(ui, cells[4], &hit_label, fg);
                theme::cell_text(ui, cells[5], &hit_ip, fg);
                theme::cell_text(ui, cells[6], &hit_comment, fg);
                row.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, hit_row_lbl.clone())
                });
                if row.clicked() {
                    clicked = Some(hit_id);
                }
                let has_req = !hit_req.trim().is_empty();
                row.context_menu(|ui| {
                    if theme::context_menu_item(ui, p, "Copy payload", None, true).clicked() {
                        ui.ctx().copy_text(hit_payload.clone());
                        ui.close_menu();
                    }
                    if theme::context_menu_item(ui, p, "Copy raw request", None, has_req).clicked() {
                        ui.ctx().copy_text(hit_req.clone());
                        ui.close_menu();
                    }
                    ui.separator();
                    // the tools that work on a request need one: a lookup carries none
                    if theme::context_menu_item(ui, p, "Send to Repeater", None, has_req).clicked() {
                        *action = Some(InteractorRowAction::Repeater(hit_id));
                        ui.close_menu();
                    }
                    if theme::context_menu_item(ui, p, "Send to Organizer", None, has_req).clicked() {
                        *action = Some(InteractorRowAction::Organizer(hit_id));
                        ui.close_menu();
                    }
                    // the Decoder takes the transcript when there is one and the payload
                    // otherwise, so it is worth offering either way
                    if theme::context_menu_item(ui, p, "Send to Decoder", None, true).clicked() {
                        *action = Some(InteractorRowAction::Decoder(hit_id));
                        ui.close_menu();
                    }
                    // and the programs the user registered, on the address the interaction
                    // stands for with whatever transcript came with it
                    append_external_tools_menu(ui, app, &hit_url, &hit_req, &hit_resp);
                    ui.separator();
                    if theme::context_menu_item(ui, p, "Remove", None, true).clicked() {
                        *action = Some(InteractorRowAction::Remove(hit_id));
                        ui.close_menu();
                    }
                });
            }
        });
    });
    if let Some(col) = sort_click {
        app.interactor_view.click_column(col);
    }
    if let Some(id) = clicked {
        // clicking the row that is open closes it again
        app.interactor_sel = (app.interactor_sel != Some(id)).then_some(id);
    }
}

/// Carry out what a row's context menu asked for.
fn interactor_apply(app: &mut App, action: InteractorRowAction) {
    let id = match action {
        InteractorRowAction::Remove(id) | InteractorRowAction::Repeater(id) | InteractorRowAction::Organizer(id) | InteractorRowAction::Decoder(id) => id,
    };
    let Some(hit) = app.interactor_interactions.iter().find(|h| h.id == id).cloned() else {
        return;
    };
    match action {
        InteractorRowAction::Remove(_) => {
            app.interactor_interactions.retain(|h| h.id != id);
            if app.interactor_sel == Some(id) {
                app.interactor_sel = None;
            }
            // that may have been the last interaction of its protocol
            app.project.interactor_view.reconcile(&app.project.interactor_interactions);
        }
        InteractorRowAction::Repeater(_) => actions::send_interactor_to_repeater(app, &hit),
        InteractorRowAction::Organizer(_) => actions::send_interactor_to_organizer(app, &hit),
        InteractorRowAction::Decoder(_) => actions::send_interactor_to_decoder(app, &hit),
    }
}

/// Up and Down move the selection through the rows as they are shown -- sorted and filtered
/// as they are, which is the order the eye is following. Held back while something has the
/// keyboard, so an arrow key in the search box moves the cursor and not the row.
fn interactor_keyboard_navigation(app: &mut App, ui: &mut Ui, rows: &[usize]) {
    if rows.is_empty() || ui.memory(|m| m.focused()).is_some() {
        return;
    }
    let (down, up) = ui.input(|i| (i.key_pressed(egui::Key::ArrowDown), i.key_pressed(egui::Key::ArrowUp)));
    if !down && !up {
        return;
    }
    let ids: Vec<usize> = rows.iter().map(|&i| app.interactor_interactions[i].id).collect();
    let at = app.interactor_sel.and_then(|id| ids.iter().position(|&x| x == id));
    let next = match (at, down) {
        // nothing selected yet: Down takes the first row, Up the last
        (None, true) => 0,
        (None, false) => ids.len() - 1,
        (Some(i), true) => (i + 1).min(ids.len() - 1),
        (Some(i), false) => i.saturating_sub(1),
    };
    app.interactor_sel = Some(ids[next]);
}

/// What the selected interaction carried, in a pane that can be dragged taller or shorter.
/// Nothing is registered at all when no row is open, so the table has the whole tab to itself.
fn interactor_detail_pane(app: &mut App, ui: &mut Ui, p: &Palette) {
    let Some(hit) = app.interactor_sel.and_then(|id| app.interactor_interactions.iter().find(|h| h.id == id)).cloned() else {
        return;
    };
    let label = crate::interactor::label_of(app.interactor_session.as_ref(), &hit);
    let avail = ui.available_height();
    let max_int_h = (avail - 120.0).max(80.0);
    let min_int_h = 120.0_f32.min(max_int_h);
    egui::TopBottomPanel::bottom("interactor_detail")
        .resizable(true)
        .default_height(280.0_f32.clamp(min_int_h, max_int_h))
        .min_height(min_int_h)
        // as in the traffic tables: the pane can never grow over the table above it
        .max_height(max_int_h)
        .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin { top: 6, ..Default::default() }))
        .show_separator_line(true)
        .show_inside(ui, |ui| {
            if hit.has_message() {
                interactor_transcript(app, ui, p, &hit, &label);
            } else {
                interactor_callback_details(ui, p, &hit, &label);
            }
        });
}

/// One name and its value, selectable so it can be copied out.
fn interactor_field(ui: &mut Ui, p: &Palette, name: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    ui.label(RichText::new(format!("{name}:")).size(theme::FONT_CAPTION).color(p.disabled));
    ui.add(egui::Label::new(RichText::new(value).size(theme::FONT_UI).color(p.text)).selectable(true).wrap());
    ui.end_row();
}

/// An interaction that carried a message: what came in, what was answered, and the rest of
/// what the relay said about it.
fn interactor_transcript(app: &mut App, ui: &mut Ui, p: &Palette, hit: &crate::interactor::InteractorInteraction, label: &str) {
    let has_response = !hit.raw_response.trim().is_empty();
    let request_title = if crate::interactor::normalize_protocol(&hit.interaction_type).starts_with("HTTP") { "Request" } else { "Transcript" };
    let columns = if has_response { 3 } else { 2 };
    // Bound editors in an auto_shrink([false, false]) scroll area so the bottom panel keeps
    // the exact height it was dragged to without content-driven drift.
    egui::ScrollArea::vertical().id_salt("interactor_detail_scroll").auto_shrink([false, false]).show(ui, |ui| {
        let h = (ui.available_height() - 24.0).max(90.0);
        let (out_req, out_resp) = theme::columns(ui, columns, |cols| {
            cols[0].label(bold(request_title, theme::FONT_UI).color(p.strong));
            let req = editor::message_view(&mut cols[0], p, "interactor_req", &hit.raw_request, h);
            let resp = has_response.then(|| {
                cols[1].label(bold("Response", theme::FONT_UI).color(p.strong));
                editor::message_view(&mut cols[1], p, "interactor_resp", &hit.raw_response, h)
            });
            let last = columns - 1;
            cols[last].label(bold("Details", theme::FONT_UI).color(p.strong));
            egui::ScrollArea::vertical().id_salt("interactor_details").max_height(h).auto_shrink([false, false]).show(&mut cols[last], |ui| {
                egui::Grid::new("interactor_detail_grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                    interactor_field(ui, p, "Type", &hit.interaction_type);
                    interactor_field(ui, p, "Query type", &hit.query_type);
                    interactor_field(ui, p, "Full payload", &hit.payload);
                    interactor_field(ui, p, "Label", label);
                    interactor_field(ui, p, "Session ID", &hit.unique_id);
                    interactor_field(ui, p, "Client IP", &hit.client_ip);
                    interactor_field(ui, p, "Timestamp", &hit.timestamp);
                });
                if !hit.comment.trim().is_empty() {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(&hit.comment).size(theme::FONT_UI).color(p.text)).selectable(true).wrap());
                }
            });
            (req, resp)
        });
        let name = format!("Interaction {}", hit.payload);
        let hit_url = actions::interactor_interaction_url(hit);
        attach_view_context_menu(&out_req, &hit.raw_request, app, Tab::Interactor, &hit_url, &hit.raw_request, Some(&hit.raw_response), &format!("{name} request"));
        if let Some(out_resp) = out_resp {
            attach_view_context_menu(&out_resp, &hit.raw_response, app, Tab::Interactor, &hit_url, &hit.raw_request, Some(&hit.raw_response), &format!("{name} response"));
        }
    });
}

/// An interaction that carried no message of its own -- a name lookup, a connection that was
/// made and nothing more.
fn interactor_callback_details(ui: &mut Ui, p: &Palette, hit: &crate::interactor::InteractorInteraction, label: &str) {
    ui.label(bold("Callback details", theme::FONT_UI).color(p.strong));
    ui.add_space(4.0);
    egui::ScrollArea::vertical().id_salt("interactor_callback").auto_shrink([false, false]).show(ui, |ui| {
        theme::columns(ui, 2, |cols| {
            egui::Grid::new("interactor_cb_left").num_columns(2).spacing([10.0, 4.0]).show(&mut cols[0], |ui| {
                interactor_field(ui, p, "Full payload", &hit.payload);
                interactor_field(ui, p, "Type", &hit.interaction_type);
                interactor_field(ui, p, "Query type", &hit.query_type);
                interactor_field(ui, p, "Event", &hit.summary());
            });
            egui::Grid::new("interactor_cb_right").num_columns(2).spacing([10.0, 4.0]).show(&mut cols[1], |ui| {
                interactor_field(ui, p, "Label", label);
                interactor_field(ui, p, "Client IP", &hit.client_ip);
                interactor_field(ui, p, "Timestamp", &hit.timestamp);
                interactor_field(ui, p, "Session ID", &hit.unique_id);
            });
        });
        if !hit.comment.trim().is_empty() {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(&hit.comment).size(theme::FONT_UI).color(p.text)).selectable(true).wrap());
        }
    });
}

