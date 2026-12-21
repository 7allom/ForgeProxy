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
            .filter(|&(i, _)| self.include_api_keys.get(i).copied().unwrap_or(false))
            .map(|(_, pair)| pair.clone())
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
            app.mark_config_dirty();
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
    format!("Created login macro '{name}' ({} steps).", draft.built.login_macro.step_count())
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

/// Current step in the interactive "Sign in with Browser" modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserSignInPhase {
    Prompt,
    Waiting,
    Review,
}

/// Draft state for the interactive "Sign in with Browser" modal (PR 2).
#[derive(Clone, Debug)]
pub struct BrowserSignInDraft {
    pub phase: BrowserSignInPhase,
    pub start_url: String,
    pub verify_tls: bool,
    pub record_steps: bool,
    pub save_recorded_macro: bool,
    pub recorded_macro_name: String,
    pub resume_reauth: Option<crate::state::ReauthPrompt>,
    pub error: String,
    pub capture: Option<crate::cdp::InteractiveAuthCapture>,
    /// Cookies grouped by normalized domain with checkboxes so unrelated SSO/CDN domains can be excluded.
    pub domain_enabled: std::collections::BTreeMap<String, bool>,
    pub header_enabled: Vec<bool>,
    pub storage_enabled: Vec<bool>,
    pub destination: AuthCaptureDestination,
    pub host_pattern: String,
    pub rule_name: String,
    pub existing_identity_idx: Option<usize>,
    pub identity_name: String,
    pub identity_role: String,
}

fn normalized_cookie_domain(domain: &str) -> String {
    let d = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    if d.is_empty() { "(no domain)".into() } else { d }
}

fn host_from_start_url(url: &str) -> String {
    let (host_port, _) = crate::http::split_url(url.trim());
    crate::http::split_host_port(&host_port)
        .0
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

impl BrowserSignInDraft {
    pub fn for_session(start_url: String) -> Self {
        let host = host_from_start_url(&start_url);
        let host_pattern = if host.is_empty() { "*".into() } else { host };
        Self {
            phase: BrowserSignInPhase::Prompt,
            start_url,
            verify_tls: true,
            record_steps: false,
            save_recorded_macro: true,
            recorded_macro_name: format!("BrowserLogin ({host_pattern})"),
            resume_reauth: None,
            error: String::new(),
            capture: None,
            domain_enabled: std::collections::BTreeMap::new(),
            header_enabled: Vec::new(),
            storage_enabled: Vec::new(),
            destination: AuthCaptureDestination::SessionRuleAndVars,
            rule_name: format!("Browser ({host_pattern})"),
            host_pattern,
            existing_identity_idx: None,
            identity_name: "Browser user".into(),
            identity_role: "captured".into(),
        }
    }

    pub fn for_identity(start_url: String, identity_idx: usize, identity_name: String) -> Self {
        let mut d = Self::for_session(start_url);
        d.destination = AuthCaptureDestination::UserIdentity;
        d.existing_identity_idx = Some(identity_idx);
        d.identity_name = identity_name;
        d
    }

    pub fn set_capture(&mut self, capture: crate::cdp::InteractiveAuthCapture) {
        let mut domains = std::collections::BTreeMap::new();
        for c in &capture.cookies {
            domains.entry(normalized_cookie_domain(&c.domain)).or_insert(true);
        }
        self.header_enabled = vec![true; capture.observed_headers.len()];
        self.storage_enabled = capture.storage_tokens.iter().map(|t| t.is_jwt).collect();
        if self.host_pattern == "*" {
            if let Some(first_origin) = capture.observed_headers.first().map(|(o, _, _)| o.as_str()) {
                let h = host_from_start_url(first_origin);
                if !h.is_empty() {
                    self.host_pattern = h;
                }
            } else if let Some(first_dom) = domains.keys().next() {
                if first_dom != "(no domain)" {
                    self.host_pattern = first_dom.clone();
                }
            }
        }
        self.domain_enabled = domains;
        self.capture = Some(capture);
        self.error.clear();
        self.phase = BrowserSignInPhase::Review;
    }

    /// Build a reusable [`AuthCaptureDraft`] from checked domains, headers, and storage tokens.
    pub fn to_auth_capture_draft(&self) -> Option<AuthCaptureDraft> {
        let capture = self.capture.as_ref()?;
        let cookies: Vec<crate::session::CookieEntry> = capture
            .cookies
            .iter()
            .filter(|c| {
                self.domain_enabled
                    .get(&normalized_cookie_domain(&c.domain))
                    .copied()
                    .unwrap_or(true)
            })
            .cloned()
            .collect();

        let mut selected_headers: Vec<(String, String)> = Vec::new();
        for (i, (_origin, name, value)) in capture.observed_headers.iter().enumerate() {
            if self.header_enabled.get(i).copied().unwrap_or(false) {
                selected_headers.push((name.clone(), value.clone()));
            }
        }
        let has_auth = selected_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
        for (i, tok) in capture.storage_tokens.iter().enumerate() {
            if !self.storage_enabled.get(i).copied().unwrap_or(false) {
                continue;
            }
            if !has_auth && !selected_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                selected_headers.push(("Authorization".into(), format!("Bearer {}", tok.value)));
            } else {
                selected_headers.push((format!("X-Storage-{}", tok.key), tok.value.clone()));
            }
        }

        let https = self.start_url.trim().to_ascii_lowercase().starts_with("https://");
        let artifacts = capture.to_session_artifacts(&self.host_pattern, https, cookies, &selected_headers);
        let include_cookies = !artifacts.cookies.is_empty();
        let include_bearer = artifacts.bearer_token.is_some();
        let include_api_keys = vec![true; artifacts.api_key_headers.len()];
        Some(AuthCaptureDraft {
            artifacts,
            destination: self.destination,
            include_cookies,
            include_bearer,
            include_api_keys,
            host_pattern: self.host_pattern.clone(),
            rule_name: self.rule_name.clone(),
            existing_identity_idx: self.existing_identity_idx,
            identity_name: self.identity_name.clone(),
            identity_role: self.identity_role.clone(),
        })
    }
}

/// Suggest a default start URL for "Sign in with Browser" from active Repeater tab, Target Scope,
/// or the most recent Proxy history entry.
pub fn suggested_signin_url(app: &App) -> String {
    if let Some(tab) = app.repeater_tabs.get(app.active_repeater_tab) {
        let u = tab.url.trim();
        if u.starts_with("http://") || u.starts_with("https://") {
            return u.to_string();
        }
    }
    for rule in &app.target_scope.include {
        if !rule.enabled {
            continue;
        }
        let h = rule.host.trim();
        if !h.is_empty() && !h.contains('*') && !h.contains('[') && !h.contains('(') {
            let prefix = if rule.file.trim().is_empty() { "/" } else { rule.file.trim() };
            let scheme = if matches!(rule.protocol, crate::scope::ScopeProtocol::Http) { "http" } else { "https" };
            return format!("{scheme}://{h}{prefix}");
        }
    }
    if let Some(row) = app.global.history.rows().back() {
        let u = row.url.trim();
        if u.starts_with("http://") || u.starts_with("https://") {
            return u.to_string();
        }
    }
    String::new()
}

/// Commit a reviewed [`BrowserSignInDraft`] by reusing [`apply_auth_capture`], saving any
/// recorded browser login steps as a `MacroKind::Browser` macro, and resuming a paused task if
/// triggered by `SessionRefreshError::InteractiveRequired`.
pub fn apply_browser_signin(app: &mut App, draft: &BrowserSignInDraft) -> String {
    let Some(cap_draft) = draft.to_auth_capture_draft() else {
        return "No captured browser session to apply.".into();
    };
    let mut msg = apply_auth_capture(app, &cap_draft);
    if draft.save_recorded_macro {
        if let Some(capture) = &draft.capture {
            if !capture.recorded_steps.is_empty() {
                let mname = if draft.recorded_macro_name.trim().is_empty() {
                    "BrowserLogin".to_string()
                } else {
                    draft.recorded_macro_name.trim().to_string()
                };
                let login_macro = crate::session::LoginMacro::new_browser(
                    mname.clone(),
                    capture.recorded_steps.clone(),
                    Some(draft.start_url.trim().to_string()),
                );
                let mut mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
                let idx = if let Some(pos) = mgr.macros.iter().position(|m| m.name == mname) {
                    mgr.macros[pos] = login_macro;
                    pos
                } else {
                    mgr.macros.push(login_macro);
                    mgr.macros.len() - 1
                };
                if let Some(rule) = mgr
                    .rules
                    .iter_mut()
                    .find(|r| r.name == draft.rule_name || r.macro_name == mname)
                {
                    rule.macro_name = mname.clone();
                }
                drop(mgr);
                app.sess_macro_sel = idx;
                msg.push_str(&format!(
                    " Saved {} recorded browser step(s) to macro '{mname}'.",
                    capture.recorded_steps.len()
                ));
            }
        }
    }
    if let Some(reauth) = &draft.resume_reauth {
        if let Some(task_id) = reauth.scan_task_id {
            if let Some(task) = app.tasks.iter().find(|t| t.id == task_id) {
                if let Some(p) = &task.pause {
                    p.store(false, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        if reauth.intruder_attack_id == Some(app.int_attack_id) {
            app.int_pause.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        app.project.reauth_prompt = None;
        msg.push_str(" Resumed paused task.");
    }
    msg
}

/// Render active auth capture / macro builder / OAuth2 preset / browser sign-in modals and the
/// non-modal re-authentication banner when a Scanner or Intruder task pauses on
/// `SessionRefreshError::InteractiveRequired`.
pub fn windows(app: &mut App, ctx: &egui::Context, p: &Palette) {
    reauth_banner(app, ctx, p);
    auth_capture_modal(app, ctx, p);
    macro_builder_modal(app, ctx, p);
    oauth2_preset_modal(app, ctx, p);
    browser_signin_modal(app, ctx, p);
}

fn reauth_banner(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(prompt) = app.project.reauth_prompt.clone() else {
        return;
    };
    let mut reopen = false;
    let mut dismiss = false;
    egui::Area::new(egui::Id::new("interactive_reauth_banner"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 56.0))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.panel)
                .stroke(egui::Stroke::new(1.5_f32, p.error))
                .corner_radius(egui::CornerRadius::same(p.corner))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(bold(&prompt.reason, theme::FONT_UI).color(p.error));
                        ui.add_space(8.0);
                        if theme::action_button(
                            ui,
                            p,
                            "Re-authenticate in Browser",
                            true,
                            egui::vec2(176.0, 24.0),
                        )
                        .clicked()
                        {
                            reopen = true;
                        }
                        if theme::plain_button(ui, p, "Dismiss", true).clicked() {
                            dismiss = true;
                        }
                    });
                });
        });
    if reopen {
        let url = suggested_signin_url(app);
        let mut draft = BrowserSignInDraft::for_session(url);
        draft.resume_reauth = Some(prompt);
        app.project.browser_signin_modal = Some(draft);
    } else if dismiss {
        app.project.reauth_prompt = None;
    }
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
        ui.label(bold(format!("Steps ({})", draft.built.login_macro.step_count()), theme::FONT_UI).color(p.strong));
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical().id_salt("macro_builder_steps").max_height(150.0).auto_shrink([false, true]).show(ui, |ui| {
                for (i, st) in draft.built.login_macro.http_steps().iter().enumerate() {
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
            if theme::action_button(ui, p, "Create & Open in Settings", !draft.built.login_macro.is_empty(), egui::vec2(170.0, 26.0)).clicked() {
                create_and_open = true;
            }
            if theme::plain_button(ui, p, "Create", !draft.built.login_macro.is_empty()).clicked() {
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

fn browser_signin_modal(app: &mut App, ctx: &egui::Context, p: &Palette) {
    let Some(mut draft) = app.project.browser_signin_modal.take() else {
        return;
    };
    let mut start_launch = false;
    let mut capture_now = false;
    let mut cancel = false;
    let mut apply = false;
    let observed_count = app
        .project
        .browser_signin_handle
        .as_ref()
        .map(|h| h.observed_headers())
        .unwrap_or(0);
    let identity_names: Vec<String> = {
        let mgr = app.session.lock().unwrap_or_else(|e| e.into_inner());
        mgr.identities.iter().map(|i| i.name.clone()).collect()
    };

    if draft.phase == BrowserSignInPhase::Waiting {
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }

    let dlg_w = theme::modal_width(ctx, 560.0);
    let modal = egui::Modal::new(egui::Id::new("browser_signin_dialog")).show(ctx, |ui| {
        ui.set_width(dlg_w);
        ui.horizontal(|ui| {
            ui.label(bold("Sign in with Browser", theme::FONT_TITLE).color(p.strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::close_button(ui, p, "Close").clicked() {
                    cancel = true;
                }
            });
        });
        ui.separator();

        match draft.phase {
            BrowserSignInPhase::Prompt => {
                egui::Grid::new("browser_signin_prompt_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                    theme::grid_label(ui, p, "Start URL:");
                    ui.add(
                        egui::TextEdit::singleline(&mut draft.start_url)
                            .desired_width(340.0)
                            .hint_text("https://app.example.com/login"),
                    );
                    ui.end_row();
                    theme::grid_label(ui, p, "TLS verification:");
                    ui.checkbox(&mut draft.verify_tls, "Verify TLS certificates (recommended for SSO / IdP)");
                    ui.end_row();
                    theme::grid_label(ui, p, "Macro recording:");
                    ui.checkbox(
                        &mut draft.record_steps,
                        "Record login steps (passwords redacted to {{secret:password}}, OTP to {{totp}})",
                    );
                    ui.end_row();
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Opens an isolated visible Chromium window allowing cross-origin SSO/IdP redirects, MFA, and CAPTCHA. Nothing is modified until you review and click Apply.")
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                );
                if !draft.error.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(&draft.error).size(theme::FONT_CAPTION).color(p.error));
                }
                ui.add_space(8.0);
                let valid_url = {
                    let u = draft.start_url.trim().to_ascii_lowercase();
                    u.starts_with("http://") || u.starts_with("https://")
                };
                theme::wrapping_toolbar(ui, p, "browser_signin_prompt_bar", 6.0, 4.0, |ui, bar| {
                    bar.item(ui, |ui| {
                        if theme::action_button(ui, p, "Open Browser", valid_url, egui::vec2(110.0, 26.0)).clicked() {
                            start_launch = true;
                        }
                    });
                    bar.item(ui, |ui| {
                        if theme::plain_button(ui, p, "Cancel", true).clicked() {
                            cancel = true;
                        }
                    });
                });
            }
            BrowserSignInPhase::Waiting => {
                ui.label(
                    RichText::new("Browser open — complete login (SSO / MFA / CAPTCHA), then click Capture & Close.")
                        .size(theme::FONT_UI)
                        .color(p.text),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Observed {observed_count} auth header(s) so far."))
                        .size(theme::FONT_CAPTION)
                        .color(p.disabled),
                );
                ui.add_space(8.0);
                theme::wrapping_toolbar(ui, p, "browser_signin_wait_bar", 6.0, 4.0, |ui, bar| {
                    bar.item(ui, |ui| {
                        if theme::action_button(ui, p, "Capture & Close", true, egui::vec2(124.0, 26.0)).clicked() {
                            capture_now = true;
                        }
                    });
                    bar.item(ui, |ui| {
                        if theme::plain_button(ui, p, "Cancel", true).clicked() {
                            cancel = true;
                        }
                    });
                });
            }
            BrowserSignInPhase::Review => {
                if let Some(capture) = &draft.capture {
                    let total_cookies = capture.cookies.len();
                    let http_only_count = capture.cookies.iter().filter(|c| c.http_only).count();
                    ui.label(
                        bold(
                            format!("Cookies by domain ({total_cookies} total, {http_only_count} HttpOnly)"),
                            theme::FONT_UI,
                        )
                        .color(p.strong),
                    );
                    if capture.cookies.is_empty() {
                        ui.label(RichText::new("No cookies captured.").size(theme::FONT_CAPTION).color(p.disabled));
                    } else {
                        let mut domain_counts: std::collections::BTreeMap<String, (usize, usize)> = std::collections::BTreeMap::new();
                        for c in &capture.cookies {
                            let entry = domain_counts.entry(normalized_cookie_domain(&c.domain)).or_insert((0, 0));
                            entry.0 += 1;
                            if c.http_only {
                                entry.1 += 1;
                            }
                        }
                        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical().id_salt("bsi_cookie_domains").max_height(120.0).auto_shrink([false, true]).show(ui, |ui| {
                                for (dom, (cnt, ho)) in &domain_counts {
                                    ui.push_id(("bsi_dom", dom), |ui| {
                                        let flag = draft.domain_enabled.entry(dom.clone()).or_insert(true);
                                        ui.checkbox(flag, format!("{dom} ({cnt} cookie(s), {ho} HttpOnly)"));
                                    });
                                }
                            });
                        });
                    }

                    if !capture.observed_headers.is_empty() {
                        ui.add_space(6.0);
                        ui.label(bold("Observed auth headers", theme::FONT_UI).color(p.strong));
                        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical().id_salt("bsi_headers").max_height(90.0).auto_shrink([false, true]).show(ui, |ui| {
                                for (i, (origin, name, val)) in capture.observed_headers.iter().enumerate() {
                                    ui.push_id(("bsi_hdr", i), |ui| {
                                        let preview = if val.len() > 26 { format!("{}...", &val[..val.floor_char_boundary(26)]) } else { val.clone() };
                                        let flag = draft.header_enabled.get_mut(i);
                                        if let Some(f) = flag {
                                            ui.checkbox(f, format!("{origin} - {name}: {preview}"));
                                        }
                                    });
                                }
                            });
                        });
                    }

                    if !capture.storage_tokens.is_empty() {
                        ui.add_space(6.0);
                        ui.label(bold("Web storage tokens", theme::FONT_UI).color(p.strong));
                        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical().id_salt("bsi_storage").max_height(90.0).auto_shrink([false, true]).show(ui, |ui| {
                                for (i, tok) in capture.storage_tokens.iter().enumerate() {
                                    ui.push_id(("bsi_tok", i), |ui| {
                                        let tag = if tok.is_jwt { " [JWT]" } else { "" };
                                        let preview = if tok.value.len() > 24 { format!("{}...", &tok.value[..tok.value.floor_char_boundary(24)]) } else { tok.value.clone() };
                                        if let Some(f) = draft.storage_enabled.get_mut(i) {
                                            ui.checkbox(f, format!("{}.{}{tag} = {preview}", tok.storage, tok.key));
                                        }
                                    });
                                }
                            });
                        });
                    }

                    if !capture.recorded_steps.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            bold(
                                format!("Recorded login steps ({})", capture.recorded_steps.len()),
                                theme::FONT_UI,
                            )
                            .color(p.strong),
                        );
                        ui.checkbox(&mut draft.save_recorded_macro, "Save recorded steps as Browser login macro");
                        if draft.save_recorded_macro {
                            ui.horizontal(|ui| {
                                theme::grid_label(ui, p, "Macro name:");
                                ui.add(egui::TextEdit::singleline(&mut draft.recorded_macro_name).desired_width(240.0));
                            });
                        }
                    }
                }

                ui.add_space(6.0);
                ui.label(bold("Destination", theme::FONT_UI).color(p.strong));
                ui.radio_value(
                    &mut draft.destination,
                    AuthCaptureDestination::SessionRuleAndVars,
                    "SessionRule + CookieJar / vars",
                );
                ui.radio_value(
                    &mut draft.destination,
                    AuthCaptureDestination::PlatformAuth,
                    "Platform Auth Rule (Project Override - Proxy + all tools)",
                );
                ui.radio_value(
                    &mut draft.destination,
                    AuthCaptureDestination::UserIdentity,
                    "User identity (multi-user access-control testing)",
                );

                ui.add_space(6.0);
                egui::Grid::new("bsi_dest_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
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
                            egui::ComboBox::from_id_salt("bsi_id_target")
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
                let has_capture = draft.capture.as_ref().is_some_and(|c| !c.is_empty());
                theme::wrapping_toolbar(ui, p, "browser_signin_review_bar", 6.0, 4.0, |ui, bar| {
                    bar.item(ui, |ui| {
                        if theme::action_button(ui, p, "Apply", has_capture, egui::vec2(72.0, 26.0)).clicked() {
                            apply = true;
                        }
                    });
                    bar.item(ui, |ui| {
                        if theme::plain_button(ui, p, "Cancel", true).clicked() {
                            cancel = true;
                        }
                    });
                });
            }
        }
    });

    if start_launch {
        let eff = app.eff().clone();
        let cfg = crate::cdp::InteractiveSignInConfig {
            start_url: draft.start_url.trim().to_string(),
            browser_override: if eff.browser_binary.trim().is_empty() {
                None
            } else {
                Some(eff.browser_binary.trim().to_string())
            },
            extra_args: eff.browser_extra_args.clone(),
            upstream: eff.upstream_proxy.clone(),
            verify_tls: draft.verify_tls,
            launch_timeout: std::time::Duration::from_secs(20),
            record_steps: draft.record_steps,
        };
        let tx = app.global.tx.clone();
        let handle = crate::cdp::InteractiveSignInHandle::spawn(cfg, move |res| {
            let _ = tx.send(crate::state::Job::BrowserSignInDone(res));
        });
        app.project.browser_signin_handle = Some(handle);
        draft.phase = BrowserSignInPhase::Waiting;
        draft.error.clear();
        app.project.browser_signin_modal = Some(draft);
    } else if capture_now {
        if let Some(handle) = &app.project.browser_signin_handle {
            handle.request_capture();
        }
        app.project.browser_signin_modal = Some(draft);
    } else if apply {
        let msg = apply_browser_signin(app, &draft);
        app.toast(theme::NoticeKind::Success, msg);
    } else if modal.should_close() || cancel {
        if let Some(handle) = app.project.browser_signin_handle.take() {
            handle.cancel();
        }
    } else {
        app.project.browser_signin_modal = Some(draft);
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

    #[test]
    fn browser_signin_domain_checkbox_exclusion_and_apply_targets() {
        let mut app = crate::test_utils::MockAppBuilder::new().build();
        let mut draft = BrowserSignInDraft::for_session("https://app.example.com/login".into());
        assert!(draft.verify_tls, "visible sign-in must verify TLS by default");
        let capture = crate::cdp::InteractiveAuthCapture {
            cookies: vec![
                crate::session::CookieEntry {
                    name: "app_sid".into(),
                    value: "v1".into(),
                    domain: ".app.example.com".into(),
                    path: "/".into(),
                    secure: true,
                    http_only: true,
                },
                crate::session::CookieEntry {
                    name: "cdn_track".into(),
                    value: "t1".into(),
                    domain: "cdn.unrelated.example".into(),
                    path: "/".into(),
                    secure: true,
                    http_only: false,
                },
            ],
            storage_tokens: vec![],
            observed_headers: vec![
                (
                    "https://api.example.com".into(),
                    "Authorization".into(),
                    "Bearer tok_bsi_1".into(),
                ),
                (
                    "https://api.example.com".into(),
                    "X-Auth-Token".into(),
                    "xtok_2".into(),
                ),
            ],
            recorded_steps: vec![],
        };
        draft.set_capture(capture);
        assert_eq!(draft.phase, BrowserSignInPhase::Review);
        assert_eq!(draft.domain_enabled.get("app.example.com"), Some(&true));
        assert_eq!(draft.domain_enabled.get("cdn.unrelated.example"), Some(&true));

        // Uncheck the unrelated CDN domain before applying.
        draft.domain_enabled.insert("cdn.unrelated.example".into(), false);
        apply_browser_signin(&mut app, &draft);
        {
            let mgr = app.session.lock().unwrap();
            assert_eq!(mgr.cookie_jar.entries.len(), 1);
            assert_eq!(mgr.cookie_jar.entries[0].name, "app_sid");
            assert_eq!(mgr.vars.get("access_token").map(String::as_str), Some("tok_bsi_1"));
            assert_eq!(mgr.vars.get("x_auth_token").map(String::as_str), Some("xtok_2"));
        }

        // Also apply to PlatformAuth override and verify config_rev advances.
        let rev_before = app.global.config_rev;
        let mut pa_draft = draft.clone();
        pa_draft.destination = AuthCaptureDestination::PlatformAuth;
        apply_browser_signin(&mut app, &pa_draft);
        assert_ne!(app.global.config_rev, rev_before, "PlatformAuth capture must mark config dirty");
        let pa = app.overrides.platform_auth.as_ref().expect("platform_auth override set");
        assert!(pa.iter().any(|r| r.scheme == crate::auth::AuthScheme::Bearer && r.token == "tok_bsi_1"));

        // Reset clears active modal/handle cleanly.
        app.project.browser_signin_modal = Some(draft);
        crate::project_app::reset(&mut app);
        assert!(app.project.browser_signin_modal.is_none());
        assert!(app.project.browser_signin_handle.is_none());
    }
}
