//! Exposure checks that request well-known paths near the target and confirm the response by a
//! signature, not just a 200, so a soft error page is not mistaken for a real file.

use crate::checks::active::Sender;
use crate::insertion::PreparedRequest;
use crate::scan::{Confidence, Finding, EXPOSED_FILE};

/// The scheme-and-authority of a URL, with no path.
fn origin(url: &str) -> String {
    let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
    match url[scheme_end..].find('/') {
        Some(i) => url[..scheme_end + i].to_string(),
        None => url.trim_end_matches('/').to_string(),
    }
}

/// A path to try and the signature that confirms a real file sits there.
struct Probe {
    path: &'static str,
    /// A plain substring the body must contain, or a regex when it starts with `re:`.
    signature: &'static str,
    note: &'static str,
}

// The paths are the target's own artifacts a misconfigured server leaks; the notes describe them
// without naming any tool.
const PROBES: &[Probe] = &[
    Probe { path: "/.git/HEAD", signature: "ref:", note: "a version-control metadata file is served, so the repository history is reachable" },
    Probe { path: "/.git/config", signature: "[core]", note: "a version-control configuration file is served, so the repository history is reachable" },
    Probe { path: "/.svn/entries", signature: "re:(?m)^(\\d+|dir)$", note: "Subversion repository metadata is served" },
    Probe { path: "/.hg/requires", signature: "revlogv1", note: "Mercurial repository metadata is served" },
    Probe { path: "/.env", signature: "re:(?m)^[A-Z][A-Z0-9_]+=", note: "an environment file is served, which usually holds credentials and keys" },
    Probe { path: "/.env.local", signature: "re:(?m)^[A-Z][A-Z0-9_]+=", note: "a local environment file is served, which may hold credentials and keys" },
    Probe { path: "/.env.production", signature: "re:(?m)^[A-Z][A-Z0-9_]+=", note: "a production environment file is served, which may hold credentials and keys" },
];

/// Probe backup and temporary copies of a discovered file URL (e.g. `index.php.bak`, `config.json~`,
/// `app.js.orig`, `settings.yml.old`), guarded by a per-directory soft-404 baseline.
pub fn backup_copies(url: &str, in_scope: &dyn Fn(&str) -> bool, send: &mut Sender) -> Vec<Finding> {
    let never_stop = std::sync::atomic::AtomicBool::new(false);
    backup_copies_with_stop(url, in_scope, &never_stop, send)
}

/// Same as [`backup_copies`], checking `stop` before every probe so cancelled scans exit promptly.
pub fn backup_copies_with_stop(
    url: &str,
    in_scope: &dyn Fn(&str) -> bool,
    stop: &std::sync::atomic::AtomicBool,
    send: &mut Sender,
) -> Vec<Finding> {
    use std::sync::atomic::Ordering;
    if stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let origin = origin(url);
    let path = url[origin.len()..].split(['?', '#']).next().unwrap_or("");
    let Some(filename) = path.rsplit('/').next().filter(|f| !f.is_empty() && f.contains('.')) else {
        return Vec::new();
    };
    let dir = &path[..path.len() - filename.len()];
    let get = |u: &str| PreparedRequest { method: "GET".into(), url: u.to_string(), headers: Vec::new(), body: String::new() };
    let missing = format!("{origin}{dir}{}.bak", crate::insertion::nonce());
    let soft = in_scope(&missing)
        .then(|| send(&get(&missing), false))
        .filter(|r| r.status.starts_with("200"))
        .map(|r| r.body);

    let mut out = Vec::new();
    for suffix in [".bak", "~", ".orig", ".old"] {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let candidate = format!("{origin}{path}{suffix}");
        if !in_scope(&candidate) {
            continue;
        }
        let req = get(&candidate);
        let r = send(&req, false);
        if !r.status.starts_with("200") || r.body.trim().is_empty() {
            continue;
        }
        if soft.as_deref().is_some_and(|s| s == r.body) {
            continue;
        }
        let low = r.body.to_ascii_lowercase();
        if low.contains("<html") || low.contains("<!doctype") {
            continue;
        }
        let (host, p) = crate::http::split_url(&candidate);
        let mut f = Finding::new(
            EXPOSED_FILE,
            Confidence::Firm,
            &host,
            &p,
            &format!(
                "A backup or temporary copy of \"{filename}\" is served at {p}. Backup files often \
                 expose unparsed source code or configuration secrets; remove them from the web root."
            ),
        );
        f.point = p;
        f.request = req.to_raw();
        f.response = r.raw_response();
        out.push(f);
    }
    out
}

/// Request each well-known path at the target's origin and report the files whose content
/// matches, skipping anything that merely returns a 200 HTML page (a soft error).
#[cfg_attr(not(test), allow(dead_code))]
pub fn exposed_files(start: &str, send: &mut Sender) -> Vec<Finding> {
    exposed_files_scoped(start, &|_| true, send)
}

/// The directories a file may be exposed under, nearest last: the origin root, then each
/// directory on the way to `url`'s path, at most `MAX_LEVELS` of them. An application mounted
/// at `/app/` keeps its `.env` at `/app/.env`, not at the origin root.
pub fn probe_bases(url: &str) -> Vec<String> {
    const MAX_LEVELS: usize = 3;
    let origin = origin(url);
    let path = url[origin.len()..].split(['?', '#']).next().unwrap_or("");
    let dirs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // the last segment is a file unless the path ends in a slash
    let dir_count = if path.ends_with('/') { dirs.len() } else { dirs.len().saturating_sub(1) };
    let mut out = vec![origin.clone()];
    let mut cur = origin;
    for seg in dirs.iter().take(dir_count.min(MAX_LEVELS)) {
        cur = format!("{cur}/{seg}");
        out.push(cur.clone());
    }
    out
}

/// Same as [`exposed_files`], honoring a caller-supplied scope predicate so probes cannot leave
/// a path-scoped engagement. Every directory from the origin down to the target is tried, and a
/// file only counts when its signature matches and its body is not the same page a request for
/// a file that cannot exist gets back (a soft 404 of any content type).
pub fn exposed_files_scoped(start: &str, in_scope: &dyn Fn(&str) -> bool, send: &mut Sender) -> Vec<Finding> {
    let never_stop = std::sync::atomic::AtomicBool::new(false);
    exposed_files_scoped_with_stop(start, in_scope, &never_stop, send)
}

/// Same as [`exposed_files_scoped`], checking `stop` before every directory baseline and probe.
pub fn exposed_files_scoped_with_stop(
    start: &str,
    in_scope: &dyn Fn(&str) -> bool,
    stop: &std::sync::atomic::AtomicBool,
    send: &mut Sender,
) -> Vec<Finding> {
    use std::sync::atomic::Ordering;
    let get = |url: &str| PreparedRequest { method: "GET".into(), url: url.to_string(), headers: Vec::new(), body: String::new() };
    let mut out = Vec::new();
    for base in probe_bases(start) {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // what this directory answers for a name that is certainly not there
        let missing = format!("{base}/{}.txt", crate::insertion::nonce());
        let soft = in_scope(&missing).then(|| send(&get(&missing), false)).filter(|r| r.status.starts_with("200")).map(|r| r.body);
        for probe in PROBES {
            if stop.load(Ordering::Relaxed) {
                return out;
            }
            let url = format!("{base}{}", probe.path);
            if !in_scope(&url) {
                continue;
            }
            let req = get(&url);
            let r = send(&req, false);
            if !r.status.starts_with("200") {
                continue;
            }
            if soft.as_deref().is_some_and(|s| s == r.body) {
                continue;
            }
            let low = r.body.to_ascii_lowercase();
            // a page that looks like HTML is almost always a soft error, not the raw file
            if low.contains("<html") || low.contains("<!doctype") {
                continue;
            }
            let matched = if let Some(pat) = probe.signature.strip_prefix("re:") {
                crate::regex_cache::get(pat).is_some_and(|re| re.is_match(&r.body))
            } else {
                r.body.contains(probe.signature)
            };
            if matched {
                let (host, path) = crate::http::split_url(&url);
                let mut f = Finding::new(
                    EXPOSED_FILE,
                    Confidence::Firm,
                    &host,
                    &path,
                    &format!("A sensitive file is exposed at {path}: {}. Block access to it or remove it from the web root.", probe.note),
                );
                f.point = path.clone();
                f.request = req.to_raw();
                f.response = r.raw_response();
                out.push(f);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_reach_every_directory_down_to_the_target() {
        assert_eq!(probe_bases("https://a.test/app/admin/x.php?y=1"), vec!["https://a.test", "https://a.test/app", "https://a.test/app/admin"]);
        assert_eq!(probe_bases("https://a.test/app/"), vec!["https://a.test", "https://a.test/app"]);
        assert_eq!(probe_bases("https://a.test"), vec!["https://a.test"]);
    }

    #[test]
    fn a_plain_text_soft_404_is_not_an_exposed_file() {
        // every missing path answers 200 with the same text, which happens to look like an env file
        let mut srv = |_: &PreparedRequest, _f: bool| crate::http::SendResult {
            status: "200 OK".into(),
            version: "HTTP/1.1".into(),
            body: "NOT_FOUND=1\n".into(),
            raw_body: None,
            elapsed: Default::default(),
            headers: String::new(),
            length: 12,
            mime: "text/plain".into(),
            error: None,
        };
        assert!(exposed_files("https://a.test/", &mut srv).is_empty());
    }

    #[test]
    fn file_checks_with_stop_abort_immediately() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let stop = AtomicBool::new(false);
        let calls = AtomicUsize::new(0);
        let mut srv = |_: &PreparedRequest, _f: bool| {
            calls.fetch_add(1, Ordering::SeqCst);
            stop.store(true, Ordering::SeqCst);
            crate::http::SendResult {
                status: "404 Not Found".into(),
                version: "HTTP/1.1".into(),
                body: String::new(),
                raw_body: None,
                elapsed: Default::default(),
                headers: String::new(),
                length: 0,
                mime: String::new(),
                error: None,
            }
        };
        let _ = exposed_files_scoped_with_stop("https://a.test/app/sub/index.php", &|_| true, &stop, &mut srv);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "exposed_files should stop right after stop is raised");

        let stop2 = AtomicBool::new(false);
        let calls2 = AtomicUsize::new(0);
        let mut srv2 = |_: &PreparedRequest, _f: bool| {
            calls2.fetch_add(1, Ordering::SeqCst);
            stop2.store(true, Ordering::SeqCst);
            crate::http::SendResult {
                status: "404 Not Found".into(),
                version: "HTTP/1.1".into(),
                body: String::new(),
                raw_body: None,
                elapsed: Default::default(),
                headers: String::new(),
                length: 0,
                mime: String::new(),
                error: None,
            }
        };
        let _ = backup_copies_with_stop("https://a.test/config.php", &|_| true, &stop2, &mut srv2);
        assert_eq!(calls2.load(Ordering::SeqCst), 1, "backup_copies should stop right after stop is raised");
    }
}
