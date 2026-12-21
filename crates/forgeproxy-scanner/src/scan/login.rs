use super::*;

/// Submit `login` to the first password form on `page`, given the response `pre` that page was
/// fetched with. Returns the Cookie header to carry for the rest of the scan, or None when the
/// page holds no login form.
pub(super) enum LoginOutcome {
    NoForm,
    Succeeded {
        cookies: Vec<(String, String)>,
        action: String,
        final_status: String,
        cookie_count: usize,
    },
    Failed {
        action: String,
        reason: String,
    },
}

///
/// The session-fixation check lives here because it needs both sides of the exchange: a session
/// identifier that was already set before the login and is unchanged after it is one an attacker
/// can fix in a victim's browser beforehand.
#[allow(clippy::too_many_arguments)]
pub(super) fn attempt_login(
    page: &str,
    pre: &crate::http::SendResult,
    login: &Login,
    net: &ScanNet<'_>,
    has_explicit_scope: bool,
    in_scope: &dyn Fn(&str) -> bool,
    history: &mut ScanHistory,
    sink: &mut ScanSink<'_>,
    findings: &mut Vec<Finding>,
) -> LoginOutcome {
    let page_origin = origin_of_url(page);
    // the form that most looks like a sign-in form, never a sign-up or change-password one
    let Some(form) = crate::crawler::parse_forms(page, &pre.body)
        .into_iter()
        .filter(|f| {
            if has_explicit_scope {
                in_scope(&f.action)
            } else {
                origin_of_url(&f.action) == page_origin && in_scope(&f.action)
            }
        })
        .filter_map(|f| crate::crawler::login_score(&f).map(|score| (score, f)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, f)| f)
    else {
        return LoginOutcome::NoForm;
    };
    let form_sig = form.signature();
    let action = form.action.clone();
    let pre_all = all_set_cookies(&pre.headers);
    let pre_ids = session_ids(&pre.headers);
    let req = crate::crawler::login_request(&form, &login.username, &login.password);

    // Follow up to 5 redirect hops manually with follow_redirects = false so Set-Cookie headers
    // on intermediate 302/303 hops are never lost.
    let mut jar = pre_all.clone();
    let mut new_cookies: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut cur_method = req.method.clone();
    let mut cur_url = req.url.clone();
    let mut cur_headers = req.headers.clone();
    let mut cur_body = req.body.clone();
    let mut first_status = String::new();
    let mut redirected = false;
    let mut final_resp: Option<crate::http::SendResult> = None;

    for hop in 0..=5usize {
        if net.stop.load(std::sync::atomic::Ordering::Relaxed) {
            return LoginOutcome::Failed { action, reason: "scan stopped".into() };
        }
        cur_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        let cookie_str = jar
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_str.is_empty() {
            cur_headers.push(("Cookie".to_string(), cookie_str));
        }
        let resp = net.pool.send_with_pause(net.stop, net.pause, || {
            crate::http::send(&cur_method, &cur_url, &cur_headers, &cur_body, false, true, net.opts)
        });
        let elapsed = resp.elapsed;
        let raw = crate::insertion::PreparedRequest {
            method: cur_method.clone(),
            url: cur_url.clone(),
            headers: cur_headers.clone(),
            body: cur_body.clone(),
        }
        .to_raw();
        let login_eligible = is_valid_endpoint_response(&resp);
        history.record(&cur_method, &cur_url, &raw, elapsed, &resp, login_eligible, false);
        sink(&cur_method, &cur_url, &raw, elapsed, &resp, login_eligible);
        if hop == 0 {
            first_status = resp.status.clone();
        }
        for (n, v) in all_set_cookies(&resp.headers) {
            if v.is_empty() {
                jar.remove(&n);
            } else {
                jar.insert(n.clone(), v.clone());
            }
            new_cookies.insert(n, v);
        }
        let code = crate::http::status_code(&resp.status).unwrap_or(0);
        let next_loc = if matches!(code, 301 | 302 | 303 | 307 | 308) {
            crate::checks::header_value(&resp.headers, "location")
                .and_then(|loc| crate::crawler::resolve_url(&cur_url, &loc))
                .filter(|u| {
                    if has_explicit_scope {
                        in_scope(u)
                    } else {
                        origin_of_url(u) == page_origin && in_scope(u)
                    }
                })
        } else {
            None
        };
        final_resp = Some(resp);
        if let Some(next_url) = next_loc {
            redirected = true;
            if matches!(code, 301 | 302 | 303) {
                cur_method = "GET".into();
                cur_body.clear();
                cur_headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
                });
            }
            cur_url = next_url;
        } else {
            break;
        }
    }

    let Some(final_resp) = final_resp else {
        return LoginOutcome::Failed { action, reason: "login request did not run".into() };
    };
    if let Some(err) = &final_resp.error {
        return LoginOutcome::Failed { action, reason: err.clone() };
    }
    let first_code = crate::http::status_code(&first_status).unwrap_or(0);
    let final_code = crate::http::status_code(&final_resp.status).unwrap_or(0);
    if first_code >= 400 || final_code >= 400 {
        let status = if first_code >= 400 { first_status } else { final_resp.status };
        let label = if matches!(first_code, 401 | 403) || matches!(final_code, 401 | 403) {
            "server rejected credentials"
        } else {
            "login returned error status"
        };
        return LoginOutcome::Failed {
            action,
            reason: format!("{label} ({status})"),
        };
    }
    let out_ind = login.logged_out_indicator.trim();
    if !out_ind.is_empty() && final_resp.body.contains(out_ind) {
        return LoginOutcome::Failed {
            action,
            reason: format!("response matched logged-out indicator {out_ind:?}"),
        };
    }
    let in_ind = login.logged_in_indicator.trim();
    if !in_ind.is_empty() && !final_resp.body.contains(in_ind) {
        return LoginOutcome::Failed {
            action,
            reason: format!("logged-in indicator {in_ind:?} not found in post-login response"),
        };
    }

    let cookie_changed = new_cookies.iter().any(|(k, v)| !v.is_empty() && pre_all.get(k) != Some(v));
    let same_form_returned = crate::crawler::parse_forms(&cur_url, &final_resp.body)
        .iter()
        .any(|f| f.signature() == form_sig);

    let active_cookies: Vec<(&String, &String)> = jar.iter().filter(|(_, v)| !v.is_empty()).collect();
    if active_cookies.is_empty() {
        return LoginOutcome::Failed {
            action,
            reason: format!("no session cookie returned ({})", final_resp.status),
        };
    }
    if in_ind.is_empty() && same_form_returned {
        return LoginOutcome::Failed {
            action,
            reason: "login form re-appeared after submission (credentials likely rejected)".into(),
        };
    }
    if in_ind.is_empty() && !cookie_changed && !redirected {
        return LoginOutcome::Failed {
            action,
            reason: format!("no new session cookie was issued ({})", final_resp.status),
        };
    }
    let (host, path) = crate::http::split_url(page);
    for (name, before) in &pre_ids {
        if jar.get(name) == Some(before) {
            let mut f = Finding::new(SESSION_NOT_ROTATED, Confidence::Firm, &host, &path,
                &format!("The session cookie \"{name}\" was not changed when the user logged in. An \
                          attacker who fixes a victim's session identifier before login keeps access \
                          after it (session fixation); issue a fresh session on authentication."));
            f.point = format!("session cookie \"{name}\"");
            findings.push(f);
        }
    }
    let joined = active_cookies.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
    LoginOutcome::Succeeded {
        cookies: vec![("Cookie".to_string(), joined)],
        action,
        final_status: final_resp.status,
        cookie_count: active_cookies.len(),
    }
}

/// Resolve an optional `login_url` (which may be a relative path like `/login`) against `base`.
pub(crate) fn resolve_login_url(base: &str, login_url: &str) -> String {
    let trimmed = login_url.trim();
    if trimmed.is_empty() {
        return base.trim().to_string();
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        trimmed.to_string()
    } else {
        crate::crawler::resolve_url(base.trim(), trimmed).unwrap_or_else(|| trimmed.to_string())
    }
}

/// Test [`Login`] credentials against `target_url` (or `login.login_url` when set) and return
/// a concise human-readable status message for Settings UI verification.
pub fn test_login(target_url: &str, login: &Login, opts: &crate::http::SendOptions) -> Result<String, String> {
    if !login.is_set() {
        return Err("Enter both a username and a password first.".into());
    }
    let page = resolve_login_url(target_url, &login.login_url);
    let low = page.to_ascii_lowercase();
    if !low.starts_with("http://") && !low.starts_with("https://") {
        return Err("Enter a full http:// or https:// URL to test.".into());
    }
    let stop = std::sync::atomic::AtomicBool::new(false);
    let pool = crate::pool::ResourcePool::new(crate::pool::PoolSettings::default());
    let agent = crate::http::HostAgentPool::new(crate::rules::AUDIT_FOLLOW_REDIRECTS, opts.clone());
    let net = ScanNet { opts, pool: &pool, stop: &stop, pause: None, agent: &agent };
    let pre = crate::http::send("GET", &page, &[], "", true, true, opts);
    if let Some(err) = pre.error {
        return Err(format!("Could not fetch {page}: {err}"));
    }
    let mut history = ScanHistory::new(false);
    let mut findings = Vec::new();
    let mut sink = |_: &str, _: &str, _: &str, _: std::time::Duration, _: &crate::http::SendResult, _: bool| {};
    match attempt_login(&page, &pre, login, &net, false, &|_| true, &mut history, &mut sink, &mut findings) {
        LoginOutcome::NoForm => Err(format!("No login form found at {page} ({}).", pre.status)),
        LoginOutcome::Failed { action, reason } => Err(format!("Submitted to {action}, but login failed: {reason}.")),
        LoginOutcome::Succeeded { action, final_status, cookie_count, .. } => {
            Ok(format!("Logged in via {action} ({final_status}, {cookie_count} cookie(s) captured)."))
        }
    }
}

