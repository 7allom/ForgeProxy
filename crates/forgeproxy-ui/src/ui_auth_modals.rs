//! Modal dialogs for capturing sessions from HTTP history, building multi-step Login Macros,
//! and creating OAuth2 token macro presets.

use crate::session::{
    apply_captured_to_session, build_login_macro_from_exchanges, extract_session_from_request,
    oauth2_token_macro_preset, platform_auth_rules_from_captured, CapturedSessionArtifacts,
    MacroBuildResult, OAuth2GrantPreset, SessionCaptureTarget,
};
use crate::state::{App, SettingsPage};
use crate::theme::{self, bold, Palette};
use eframe::egui::{self, RichText};

/// Target store for `Use as session…`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthCaptureDestination {
    PlatformAuth,
    SessionRuleAndVars,
    UserIdentity,
}

/// Draft state for the `Use as session…` modal.
#[derive(Clone, Debug)]
pub struct AuthCaptureDraft {
    pub artifacts: CapturedSessionArtifacts,
    pub destination: AuthCaptureDestination,
    pub include_cookies: bool,
    pub include_bearer: bool,
    pub include_api_keys: Vec<bool>,
    pub host_pattern: String,
    pub rule_name: String,
    pub existing_identity_idx: Option<usize>,
    pub identity_name: String,
    pub identity_role: String,
}

impl AuthCaptureDraft {
    pub fn from_exchange(url: &str, raw_request: &str, raw_response: Option<&str>) -> Self {
        let artifacts = extract_session_from_request(url, raw_request, raw_response);
        let default_dest = if artifacts.has_header_token() {
            AuthCaptureDestination::PlatformAuth
        } else {
            AuthCaptureDestination::SessionRuleAndVars
        };
        let host = if artifacts.host.is_empty() { "*".into() } else { artifacts.host.clone() };
        let include_cookies = !artifacts.cookies.is_empty();
        let include_bearer = artifacts.bearer_token.is_some();
        let include_api_keys = vec![true; artifacts.api_key_headers.len()];
        Self {
            artifacts,
            destination: default_dest,
            include_cookies,
            include_bearer,
            include_api_keys,
            rule_name: format!("Session ({host})"),
            host_pattern: host,
            existing_identity_idx: None,
            identity_name: "Captured user".into(),
            identity_role: "captured".into(),
        }
    }

    fn filtered_artifacts(&self) -> CapturedSessionArtifacts {
        let mut out = self.artifacts.clone();
        if !self.include_cookies {
            out.cookies.clear();
        }
        if !self.include_bearer {
            out.bearer_token = None;
        }
        out.api_key_headers = self
            .artifacts
            .api_key_headers
            .iter()
            .enumerate()
            .filter_map(|(i, pair)| self.include_api_keys.get(i).copied().unwrap_or(false).then(|| pair.clone()))
            .collect();
        out
    }
}

/// Draft state for the `Create login macro…` modal.
#[derive(Clone, Debug)]
pub struct MacroBuilderDraft {
    pub macro_name: String,
    pub bind_session_rule: bool,
    pub host_pattern: String,
    pub built: MacroBuildResult,
}

impl MacroBuilderDraft {
    pub fn from_exchanges(exchanges: &[(String, String, Option<String>)]) -> Self {
        let refs: Vec<(&str, &str, Option<&str>)> = exchanges
            .iter()
            .map(|(u, req, resp)| (u.as_str(), req.as_str(), resp.as_deref()))
            .collect();
        let built = build_login_macro_from_exchanges("CapturedLogin", &refs);
        Self {
            macro_name: built.login_macro.name.clone(),
            bind_session_rule: true,
            host_pattern: built.suggested_rule.host_pattern.clone(),
            built,
        }
    }
}

/// Draft state for the `+ OAuth2 token macro` preset modal (S6).
#[derive(Clone, Debug)]
pub struct OAuth2PresetDraft {
    pub grant: OAuth2GrantPreset,
    pub macro_name: String,
    pub token_url: String,
    pub host_pattern: String,
}

impl Default for OAuth2PresetDraft {
    fn default() -> Self {
        Self {
            grant: OAuth2GrantPreset::RefreshToken,
            macro_name: "OAuth2Token".into(),
            token_url: "https://auth.example.com/oauth/token".into(),
            host_pattern: "api.example.com".into(),
        }
    }
}

/// Commit an [`AuthCaptureDraft`] into Project `Overrides.platform_auth` or `SessionManager`.
pub fn apply_auth_capture(app: &mut App, draft: &AuthCaptureDraft) -> String {
    let filtered = draft.filtered_artifacts();
    match draft.destination {
        AuthCaptureDestination::PlatformAuth => {
            let new_rules = platform_auth_rules_from_captured(
                &draft.host_pattern,
                filtered.bearer_token.as_deref(),
                &filtered.api_key_headers,
            );
            let added = new_rules.len();
            if app.overrides.platform_auth.is_none() {
                app.overrides.platform_auth = Some(app.global.settings.platform_auth.clone());
            }
            let list = app.overrides.platform_auth.get_or_insert_with(Vec::new);
            for rule in new_rules {
                if let Some(existing) = list
                    .iter_mut()
                    .find(|r| r.host == rule.host && r.scheme == rule.scheme && r.header_name == rule.header_name)
                {
                    *existing = rule;
                } else {
                    list.push(rule);
                }
            }
            if !filtered.cookies.is_empty() {
                let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
                apply_captured_to_session(
                    &mut mgr,
                    SessionCaptureTarget::SessionRuleAndVars {
                        rule_name: draft.rule_name.clone(),
                        host_pattern: draft.host_pattern.clone(),
                    },
                    &CapturedSessionArtifacts {
                        cookies: filtered.cookies.clone(),
                        host: filtered.host.clone(),
                        scheme_is_https: filtered.scheme_is_https,
                        path: filtered.path.clone(),
                        ..Default::default()
                    },
                );
            }
            format!(
                "Applied {added} Platform auth rule(s) for {} (project override).",
                draft.host_pattern
            )
        }
        AuthCaptureDestination::SessionRuleAndVars => {
            let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
            apply_captured_to_session(
                &mut mgr,
                SessionCaptureTarget::SessionRuleAndVars {
                    rule_name: draft.rule_name.clone(),
                    host_pattern: draft.host_pattern.clone(),
                },
                &filtered,
            );
            format!(
                "Updated Session rule '{}' ({} cookies, {} vars).",
                draft.rule_name,
                filtered.cookies.len(),
                usize::from(filtered.bearer_token.is_some()) + filtered.api_key_headers.len()
            )
        }
        AuthCaptureDestination::UserIdentity => {
            let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
            apply_captured_to_session(
                &mut mgr,
                SessionCaptureTarget::UserIdentity {
                    existing_idx: draft.existing_identity_idx,
                    name: draft.identity_name.clone(),
                    role: draft.identity_role.clone(),
                },
                &filtered,
            );
            format!("Saved captured credentials to User identity '{}'.", draft.identity_name)
        }
    }
}

/// Commit a [`MacroBuilderDraft`] into `SessionManager.macros` (and optionally `SessionManager.rules`).
pub fn apply_macro_builder(app: &mut App, draft: &MacroBuilderDraft, open_in_settings: bool) -> String {
    let mut login_macro = draft.built.login_macro.clone();
    let name = if draft.macro_name.trim().is_empty() {
        "CapturedLogin".to_string()
    } else {
        draft.macro_name.trim().to_string()
    };
    login_macro.name = name.clone();

    let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
    let macro_idx = if let Some(pos) = mgr.macros.iter().position(|m| m.name == name) {
        mgr.macros[pos] = login_macro;
        pos
    } else {
        mgr.macros.push(login_macro);
        mgr.macros.len() - 1
    };

    if draft.bind_session_rule {
        let mut rule = draft.built.suggested_rule.clone();
        rule.macro_name = name.clone();
        rule.name = format!("{name} rule");
        if !draft.host_pattern.trim().is_empty() {
            rule.host_pattern = draft.host_pattern.trim().to_string();
        }
        if let Some(existing) = mgr.rules.iter_mut().find(|r| r.macro_name == name) {
            *existing = rule;
        } else {
            mgr.rules.push(rule);
        }
    }
    drop(mgr);

    app.sess_macro_sel = macro_idx;
    if open_in_settings {
        app.global.settings_page = SettingsPage::Authentication;
        app.global.show_settings = true;
    }
    format!("Created login macro '{name}' ({} steps).", draft.built.login_macro.steps.len())
}

/// Commit an [`OAuth2PresetDraft`] into `SessionManager.macros`, `rules`, and `vars`.
pub fn apply_oauth2_preset(app: &mut App, draft: &OAuth2PresetDraft) -> String {
    let (login_macro, rule, initial_vars) = oauth2_token_macro_preset(
        &draft.macro_name,
        &draft.token_url,
        &draft.host_pattern,
        draft.grant,
    );
    let name = login_macro.name.clone();
    let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
    let idx = if let Some(pos) = mgr.macros.iter().position(|m| m.name == name) {
        mgr.macros[pos] = login_macro;
        pos
    } else {
        mgr.macros.push(login_macro);
        mgr.macros.len() - 1
    };
    if let Some(existing) = mgr.rules.iter_mut().find(|r| r.macro_name == name) {
        *existing = rule;
    } else {
        mgr.rules.push(rule);
    }
    for (k, v) in initial_vars {
        mgr.vars.entry(k).or_insert(v);
    }
    drop(mgr);
    app.sess_macro_sel = idx;
    format!("Created OAuth2 ({}) macro '{name}' with bound SessionRule.", draft.grant.label())
}

/// Render active auth capture / macro builder / OAuth2 preset modals.
pub fn windows(app: &mut App, ctx: &egui::Context, p: &Palette) {
    auth_capture_modal(app, ctx, p);
    macro_builder_modal(app, ctx, p);
    oauth2_preset_modal(app, ctx, p);
}

fn auth_capture_modal(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(mut draft) = app.project.auth_capture_modal.take() else {
        return;
    };
    let mut apply = false;
    let mut cancel = false;
    let identity_names: Vec<String> = {
        let mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
        mgr.identities.iter().map(|i| i.name.clone()).collect()
    };

    let dlg_w = theme::modal_width(ctx, 520.0);
    let modal = egui::Modal::new(egui::Id::new("auth_capture_dialog")).show(ctx, |ui| {
        ui.set_width(dlg_w);
        ui.horizontal(|ui| {
            ui.label(bold("Use as session", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::close_button(ui, p, "Close").clicked() {
                    cancel = true;
                }
            });
        });
        ui.separator();

        if draft.artifacts.is_empty() {
            ui.label(RichText::new("No cookies, Bearer tokens, or API-key headers were detected in this request.").size(theme::FONT_UI).color(p.disabled));
        } else {
            ui.label(bold("Captured artifacts", theme::FONT_UI).color(p.strong));
            if !draft.artifacts.cookies.is_empty() {
                ui.checkbox(
                    &mut draft.include_cookies,
                    format!("Cookies ({})", draft.artifacts.cookies.len()),
                );
            }
            if let Some(tok) = &draft.artifacts.bearer_token {
                let preview = if tok.len() > 28 { format!("{}...", &tok[..tok.floor_char_boundary(28)]) } else { tok.clone() };
                ui.checkbox(&mut draft.include_bearer, format!("Authorization: Bearer {preview}"));
            }
            for (idx, (k, v)) in draft.artifacts.api_key_headers.iter().enumerate() {
                if let Some(flag) = draft.include_api_keys.get_mut(idx) {
                    let preview = if v.len() > 24 { format!("{}...", &v[..v.floor_char_boundary(24)]) } else { v.clone() };
                    ui.checkbox(flag, format!("{k}: {preview}"));
                }
            }
        }

        ui.add_space(6.0);
        ui.label(bold("Destination", theme::FONT_UI).color(p.strong));
        ui.radio_value(
            &mut draft.destination,
            AuthCaptureDestination::PlatformAuth,
            "Platform Auth Rule (Project Override - Proxy + all tools)",
        );
        ui.radio_value(
            &mut draft.destination,
            AuthCaptureDestination::SessionRuleAndVars,
            "SessionRule + vars (CookieJar + Scanner/Repeater/Intruder)",
        );
        ui.radio_value(
            &mut draft.destination,
            AuthCaptureDestination::UserIdentity,
            "User identity (multi-user access-control testing)",
        );

        ui.add_space(6.0);
        egui::Grid::new("auth_capture_dest_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            match draft.destination {
                AuthCaptureDestination::PlatformAuth => {
                    theme::grid_label(ui, p, "Host pattern:");
                    ui.add(egui::TextEdit::singleline(&mut draft.host_pattern).desired_width(240.0));
                    ui.end_row();
                }
                AuthCaptureDestination::SessionRuleAndVars => {
                    theme::grid_label(ui, p, "Rule name:");
                    ui.add(egui::TextEdit::singleline(&mut draft.rule_name).desired_width(240.0));
                    ui.end_row();
                    theme::grid_label(ui, p, "Host pattern:");
                    ui.add(egui::TextEdit::singleline(&mut draft.host_pattern).desired_width(240.0));
                    ui.end_row();
                }
                AuthCaptureDestination::UserIdentity => {
                    theme::grid_label(ui, p, "Target identity:");
                    let selected_label = draft
                        .existing_identity_idx
                        .and_then(|i| identity_names.get(i))
                        .map(String::as_str)
                        .unwrap_or("Create new identity");
                    egui::ComboBox::from_id_salt("auth_cap_id_target")
                        .selected_text(selected_label)
                        .width(200.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut draft.existing_identity_idx, None, "Create new identity");
                            for (i, name) in identity_names.iter().enumerate() {
                                ui.selectable_value(&mut draft.existing_identity_idx, Some(i), name);
                            }
                        });
                    ui.end_row();
                    if draft.existing_identity_idx.is_none() {
                        theme::grid_label(ui, p, "Identity name:");
                        ui.add(egui::TextEdit::singleline(&mut draft.identity_name).desired_width(200.0));
                        ui.end_row();
                        theme::grid_label(ui, p, "Role:");
                        ui.add(egui::TextEdit::singleline(&mut draft.identity_role).desired_width(140.0));
                        ui.end_row();
                    }
                }
            }
        });

        ui.add_space(8.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::action_button(ui, p, "Apply", !draft.artifacts.is_empty(), egui::vec2(72.0, 26.0)).clicked() {
                apply = true;
            }
            if theme::plain_button(ui, p, "Cancel", true).clicked() {
                cancel = true;
            }
        });
    });

    if apply {
        let msg = apply_auth_capture(app, &draft);
        app.toast(theme::NoticeKind::Success, msg);
    } else if !(modal.should_close() || cancel) {
        app.project.auth_capture_modal = Some(draft);
    }
}

fn macro_builder_modal(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(mut draft) = app.project.macro_builder_modal.take() else {
        return;
    };
    let mut create = false;
    let mut create_and_open = false;
    let mut cancel = false;

    let dlg_w = theme::modal_width(ctx, 560.0);
    let modal = egui::Modal::new(egui::Id::new("macro_builder_dialog")).show(ctx, |ui| {
        ui.set_width(dlg_w);
        ui.horizontal(|ui| {
            ui.label(bold("Create login macro", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::close_button(ui, p, "Close").clicked() {
                    cancel = true;
                }
            });
        });
        ui.separator();

        egui::Grid::new("macro_builder_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Macro name:");
            ui.add(egui::TextEdit::singleline(&mut draft.macro_name).desired_width(240.0));
            ui.end_row();
            theme::grid_label(ui, p, "SessionRule:");
            ui.checkbox(&mut draft.bind_session_rule, "Bind SessionRule + vars");
            ui.end_row();
            if draft.bind_session_rule {
                theme::grid_label(ui, p, "Host pattern:");
                ui.add(egui::TextEdit::singleline(&mut draft.host_pattern).desired_width(240.0));
                ui.end_row();
            }
        });

        ui.add_space(6.0);
        ui.label(bold(format!("Steps ({})", draft.built.login_macro.steps.len()), theme::FONT_UI).color(p.strong));
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical().id_salt("macro_builder_steps").max_height(150.0).auto_shrink([false, true]).show(ui, |ui| {
                for (i, st) in draft.built.login_macro.steps.iter().enumerate() {
                    ui.label(
                        RichText::new(format!(
                            "{}. {} {} ({} extractors)",
                            i + 1,
                            st.method,
                            st.url,
                            st.extractors.len()
                        ))
                        .size(theme::FONT_CAPTION)
                        .monospace()
                        .color(p.text),
                    );
                }
            });
        });

        if !draft.built.notes.is_empty() {
            ui.add_space(6.0);
            ui.label(bold("Detected correlations", theme::FONT_UI).color(p.strong));
            egui::ScrollArea::vertical().id_salt("macro_builder_notes").max_height(90.0).auto_shrink([false, true]).show(ui, |ui| {
                for note in &draft.built.notes {
                    ui.label(RichText::new(format!("- {note}")).size(theme::FONT_CAPTION).color(p.disabled));
                }
            });
        }

        ui.add_space(8.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::action_button(ui, p, "Create & Open in Settings", !draft.built.login_macro.steps.is_empty(), egui::vec2(170.0, 26.0)).clicked() {
                create_and_open = true;
            }
            if theme::plain_button(ui, p, "Create", !draft.built.login_macro.steps.is_empty()).clicked() {
                create = true;
            }
            if theme::plain_button(ui, p, "Cancel", true).clicked() {
                cancel = true;
            }
        });
    });

    if create_and_open || create {
        let msg = apply_macro_builder(app, &draft, create_and_open);
        app.toast(theme::NoticeKind::Success, msg);
    } else if !(modal.should_close() || cancel) {
        app.project.macro_builder_modal = Some(draft);
    }
}

fn oauth2_preset_modal(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(mut draft) = app.project.oauth2_preset_modal.take() else {
        return;
    };
    let mut create = false;
    let mut cancel = false;

    let dlg_w = theme::modal_width(ctx, 480.0);
    let modal = egui::Modal::new(egui::Id::new("oauth2_preset_dialog")).show(ctx, |ui| {
        ui.set_width(dlg_w);
        ui.horizontal(|ui| {
            ui.label(bold("New OAuth2 token macro", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::close_button(ui, p, "Close").clicked() {
                    cancel = true;
                }
            });
        });
        ui.separator();

        egui::Grid::new("oauth2_preset_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            theme::grid_label(ui, p, "Grant type:");
            ui.horizontal(|ui| {
                ui.radio_value(&mut draft.grant, OAuth2GrantPreset::RefreshToken, "refresh_token");
                ui.radio_value(&mut draft.grant, OAuth2GrantPreset::ClientCredentials, "client_credentials");
            });
            ui.end_row();
            theme::grid_label(ui, p, "Macro name:");
            ui.add(egui::TextEdit::singleline(&mut draft.macro_name).desired_width(240.0));
            ui.end_row();
            theme::grid_label(ui, p, "Token URL:");
            ui.add(egui::TextEdit::singleline(&mut draft.token_url).desired_width(280.0));
            ui.end_row();
            theme::grid_label(ui, p, "Target host:");
            ui.add(egui::TextEdit::singleline(&mut draft.host_pattern).desired_width(240.0));
            ui.end_row();
        });

        ui.add_space(4.0);
        ui.label(
            RichText::new("Creates a 1-step POST form macro with placeholder client variables, /access_token JSON pointer extractor, and a bound Bearer SessionRule.")
                .size(theme::FONT_CAPTION)
                .color(p.disabled),
        );

        ui.add_space(8.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::action_button(ui, p, "Create", !draft.token_url.trim().is_empty(), egui::vec2(72.0, 26.0)).clicked() {
                create = true;
            }
            if theme::plain_button(ui, p, "Cancel", true).clicked() {
                cancel = true;
            }
        });
    });

    if create {
        let msg = apply_oauth2_preset(app, &draft);
        app.toast(theme::NoticeKind::Success, msg);
    } else if !(modal.should_close() || cancel) {
        app.project.oauth2_preset_modal = Some(draft);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_capture_defaults_to_platform_auth_for_bearer_and_applies_to_all_targets() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let draft = AuthCaptureDraft::from_exchange(
            "https://api.example.com/v1/profile",
            "GET /v1/profile HTTP/1.1\r\nHost: api.example.com\r\nCookie: sid=c_1\r\nAuthorization: Bearer jwt_tok_1\r\nX-API-Key: api_k_9\r\n\r\n",
            None,
        );
        assert_eq!(draft.destination, AuthCaptureDestination::PlatformAuth);

        apply_auth_capture(&mut app, &draft);
        let pa = app.overrides.platform_auth.as_ref().expect("platform_auth override created");
        assert_eq!(pa.len(), 2);
        assert!(pa.iter().any(|r| r.scheme == crate::auth::AuthScheme::Bearer && r.token == "jwt_tok_1"));
        assert!(pa.iter().any(|r| r.scheme == crate::auth::AuthScheme::ApiKey && r.header_name == "X-API-Key"));

        // Apply to SessionRule + vars
        let mut sr_draft = draft.clone();
        sr_draft.destination = AuthCaptureDestination::SessionRuleAndVars;
        apply_auth_capture(&mut app, &sr_draft);
        {
            let mgr = app.session.lock().unwrap();
            assert_eq!(mgr.cookie_jar.entries.len(), 1);
            assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("jwt_tok_1"));
            assert!(!mgr.rules.is_empty());
        }

        // Apply to UserIdentity.headers
        let mut id_draft = draft;
        id_draft.destination = AuthCaptureDestination::UserIdentity;
        id_draft.identity_name = "Alice".into();
        apply_auth_capture(&mut app, &id_draft);
        let mgr = app.session.lock().unwrap();
        assert_eq!(mgr.identities.len(), 1);
        assert!(mgr.identities[0].headers.iter().any(|(k, v)| k == "X-API-Key" && v == "api_k_9"));
    }

    #[test]
    fn macro_builder_and_oauth2_preset_populate_session_manager() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let mb = MacroBuilderDraft::from_exchanges(&[
            (
                "https://app.test/login".into(),
                "GET /login HTTP/1.1\r\nHost: app.test\r\n\r\n".into(),
                Some("HTTP/1.1 200 OK\r\n\r\n<input name=\"csrf\" value=\"csrf_abc_1234\">".into()),
            ),
            (
                "https://app.test/login".into(),
                "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncsrf=csrf_abc_1234".into(),
                Some("HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"jwt_ok\"}".into()),
            ),
        ]);
        apply_macro_builder(&mut app, &mb, false);

        let oauth = OAuth2PresetDraft {
            grant: OAuth2GrantPreset::RefreshToken,
            macro_name: "RefreshApi".into(),
            token_url: "https://idp.test/oauth/token".into(),
            host_pattern: "api.test".into(),
        };
        apply_oauth2_preset(&mut app, &oauth);

        let mgr = app.session.lock().unwrap();
        assert_eq!(mgr.macros.len(), 2);
        assert_eq!(mgr.rules.len(), 2);
        assert!(mgr.vars.contains_key("refresh_token"));
    }
}
