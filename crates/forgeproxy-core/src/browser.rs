//! "Open browser": start an installed browser in its own profile, set to use the proxy.
//! Chromium-family browsers take the proxy on the command line; Firefox gets it from a
//! profile preferences file. The person's normal browser profile is never touched.

use std::path::PathBuf;
use std::process::{Command, Stdio};

const CHROMIUM_FAMILY: [&str; 9] = [
    "google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "brave-browser",
    "brave", "microsoft-edge-stable", "vivaldi-stable", "thorium-browser",
];

/// `name` on PATH (with ".exe" on Windows).
fn find(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&path).map(|d| d.join(&file)).find(|p| p.is_file())
}

/// Where macOS keeps the browsers: application bundles under `/Applications` (or the user's
/// own `~/Applications`), never on PATH. (name, executable), Chromium-family first.
pub fn macos_candidates(home: &std::path::Path) -> Vec<(&'static str, PathBuf)> {
    let bundles = [
        ("chrome", "Google Chrome.app", "Google Chrome"),
        ("chromium", "Chromium.app", "Chromium"),
        ("brave", "Brave Browser.app", "Brave Browser"),
        ("msedge", "Microsoft Edge.app", "Microsoft Edge"),
        ("vivaldi", "Vivaldi.app", "Vivaldi"),
        ("firefox", "Firefox.app", "firefox"),
    ];
    let mut out = Vec::new();
    for root in [PathBuf::from("/Applications"), home.join("Applications")] {
        for (name, bundle, exe) in bundles {
            out.push((name, root.join(bundle).join("Contents").join("MacOS").join(exe)));
        }
    }
    out
}

/// Whether an executable is Firefox (which takes a profile file) rather than a browser of the
/// Chromium family (which takes command-line flags), by its file name.
pub fn is_firefox(path: &std::path::Path) -> bool {
    path.file_stem().and_then(|n| n.to_str()).is_some_and(|n| n.to_ascii_lowercase().contains("firefox"))
}

/// Where Windows installs the browsers (they're usually not on PATH): per-machine under
/// `%ProgramFiles%` and `%ProgramFiles(x86)%`, per-user under `%LOCALAPPDATA%`. Missing
/// variables fall back to the usual `C:\` locations. (name, executable), in preference order:
/// Chromium-family first, Firefox last.
pub fn windows_candidates(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Vec<(&'static str, PathBuf)> {
    let dir = |var: &str, default: &str| env(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(default));
    let pf = dir("ProgramFiles", r"C:\Program Files");
    let pf86 = dir("ProgramFiles(x86)", r"C:\Program Files (x86)");
    let local = env("LOCALAPPDATA").map(PathBuf::from);
    let mut out = Vec::new();
    let chrome = ["Google", "Chrome", "Application", "chrome.exe"];
    let edge = ["Microsoft", "Edge", "Application", "msedge.exe"];
    let brave = ["BraveSoftware", "Brave-Browser", "Application", "brave.exe"];
    let join = |base: &PathBuf, parts: &[&str]| parts.iter().fold(base.clone(), |p, part| p.join(part));
    for base in [&pf, &pf86] { out.push(("chrome", join(base, &chrome))); }
    if let Some(l) = &local { out.push(("chrome", join(l, &chrome))); }
    for base in [&pf86, &pf] { out.push(("msedge", join(base, &edge))); }
    for base in [&pf, &pf86] { out.push(("brave", join(base, &brave))); }
    if let Some(l) = &local { out.push(("brave", join(l, &brave))); }
    for base in [&pf, &pf86] { out.push(("firefox", join(base, &["Mozilla Firefox", "firefox.exe"]))); }
    out
}

/// Installed browsers in preference order: (name, executable, is Chromium-family).
fn installed() -> Vec<(String, PathBuf, bool)> {
    let mut out: Vec<(String, PathBuf, bool)> = CHROMIUM_FAMILY.iter().filter_map(|n| find(n).map(|p| (n.to_string(), p, true))).collect();
    if cfg!(target_os = "windows") {
        for (name, path) in windows_candidates(&crate::paths::env) {
            if path.is_file() && !out.iter().any(|(_, p, _)| *p == path) {
                out.push((name.to_string(), path, name != "firefox"));
            }
        }
    }
    if cfg!(target_os = "macos") {
        for (name, path) in macos_candidates(&crate::paths::home_dir()) {
            if path.is_file() && !out.iter().any(|(_, p, _)| *p == path) {
                out.push((name.to_string(), path, name != "firefox"));
            }
        }
    }
    if let Some(p) = find("firefox") {
        out.push(("firefox".to_string(), p, false));
    }
    // Chromium-family before Firefox: they take the proxy and the CA pin on the command line
    out.sort_by_key(|(_, _, chromium)| !chromium);
    out
}

/// Select the preferred Chromium-family browser from discovered candidates.
/// Prefers native Chrome builds (`google-chrome*` / `chrome`) ahead of `chromium`
/// wrappers (e.g. confined Snap packages on Ubuntu) when both are installed.
fn preferred_chromium(browsers: &[(String, PathBuf, bool)]) -> Option<(String, PathBuf)> {
    let chromium: Vec<&(String, PathBuf, bool)> =
        browsers.iter().filter(|(_, _, is_chromium)| *is_chromium).collect();
    if let Some((name, path, _)) = chromium
        .iter()
        .find(|(name, _, _)| name.starts_with("google-chrome") || name == "chrome")
    {
        return Some((name.clone(), path.clone()));
    }
    chromium.into_iter().next().map(|(name, path, _)| (name.clone(), path.clone()))
}

/// Return the first installed Chromium-family executable, or the caller's override path if set.
/// Prefers native Chrome builds (`google-chrome-stable` / `google-chrome`) ahead of `chromium`
/// wrappers (e.g. confined Snap packages on Ubuntu) when both are installed.
pub fn find_chromium(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.is_file() && !is_firefox(&pb) {
            return Some(pb);
        }
        return None;
    }
    preferred_chromium(&installed()).map(|(_, path)| path)
}

/// Where the browser lands when Settings names no page of its own.
pub const DEFAULT_START_URL: &str = "about:blank";

/// Settings > Proxy > Browser. Every field is optional: empty means "as before", so a
/// workstation that has configured none of this behaves exactly as it did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BrowserProfile {
    /// A browser to run instead of whichever one is found on the path.
    pub binary: String,
    /// A profile to keep, instead of the managed one under the app's own data directory.
    pub profile_dir: String,
    /// Extra flags, split into separate arguments the same way a tool template is: no shell
    /// is involved, so a flag carrying a space has to be quoted and nothing else is read.
    pub extra_args: String,
    /// The page to open.
    pub start_url: String,
}

impl BrowserProfile {
    /// The page to open: whatever was set, or the blank one.
    pub fn url(&self) -> &str {
        match self.start_url.trim() {
            "" => DEFAULT_START_URL,
            url => url,
        }
    }

    /// The profile directory to use, or `None` to let the managed one be used.
    pub fn chosen_profile(&self) -> Option<PathBuf> {
        match self.profile_dir.trim() {
            "" => None,
            dir => Some(PathBuf::from(dir)),
        }
    }
}

fn profile_dir(kind: &str) -> PathBuf {
    crate::paths::data_dir().join(format!("browser-{kind}"))
}

/// Format `host` for a `http://{host}:{port}` URL, bracketing bare IPv6 literals.
fn format_proxy_host(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

/// Build Firefox `user.js` proxy preferences with `host` safely escaped for a JS string literal.
fn firefox_user_js(host: &str, port: u16) -> Result<String, String> {
    let clean = host.trim();
    if clean.is_empty() || clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("Invalid proxy host for browser profile: {host:?}"));
    }
    let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!(
        "user_pref(\"network.proxy.type\", 1);\n\
         user_pref(\"network.proxy.http\", \"{escaped}\");\nuser_pref(\"network.proxy.http_port\", {port});\n\
         user_pref(\"network.proxy.ssl\", \"{escaped}\");\nuser_pref(\"network.proxy.ssl_port\", {port});\n\
         user_pref(\"network.proxy.no_proxies_on\", \"\");\n\
         user_pref(\"network.proxy.allow_hijacking_localhost\", true);\n\
         user_pref(\"browser.shell.checkDefaultBrowser\", false);\n\
         user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n\
         user_pref(\"datareporting.healthreport.uploadEnabled\", false);\n\
         user_pref(\"toolkit.telemetry.enabled\", false);\n\
         user_pref(\"app.update.auto\", false);\n\
         user_pref(\"app.normandy.enabled\", false);\n\
         user_pref(\"browser.safebrowsing.malware.enabled\", false);\n\
         user_pref(\"browser.safebrowsing.phishing.enabled\", false);\n\
         user_pref(\"browser.safebrowsing.downloads.enabled\", false);\n\
         user_pref(\"network.captive-portal-service.enabled\", false);\n\
         user_pref(\"network.connectivity-service.enabled\", false);\n\
         user_pref(\"extensions.update.enabled\", false);\n\
         user_pref(\"browser.newtabpage.activity-stream.feeds.topsites\", false);\n\
         user_pref(\"browser.aboutConfig.showWarning\", false);\n"
    ))
}

/// Chromium flags for an isolated profile using the proxy; with `spki_pin`, certificates
/// whose chain includes that key (the root CA's) are accepted. Never
/// `--ignore-certificate-errors`: every other certificate is still checked as usual.
pub fn chromium_args(profile: &std::path::Path, host: &str, port: u16, spki_pin: Option<&str>, url: &str) -> Vec<String> {
    let proxy_host = format_proxy_host(host);
    let mut args = vec![
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server=http://{proxy_host}:{port}"),
        "--proxy-bypass-list=<-loopback>".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-component-update".to_string(),
        "--disable-sync".to_string(),
        "--disable-domain-reliability".to_string(),
        "--disable-client-side-phishing-detection".to_string(),
        "--disable-component-extensions-with-background-pages".to_string(),
        "--disable-default-apps".to_string(),
        "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,AutofillServerCommunication,AccountConsistency".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-search-engine-choice-screen".to_string(),
        "--simulate-outdated-no-au=Tue, 31 Dec 2099 23:59:59 GMT".to_string(),
        "--disable-signin-scoped-device-id".to_string(),
        "--homepage=about:blank".to_string(),
    ];
    if let Some(pin) = spki_pin {
        args.push(format!("--ignore-certificate-errors-spki-list={pin}"));
    }
    args.push("--new-window".to_string());
    args.push("--".to_string());
    let start_url = if url.trim().is_empty() { DEFAULT_START_URL } else { url };
    args.push(start_url.to_string());
    args
}

/// The same, with the extra flags from Settings added after the app's own and before the page
/// to open -- so a flag given here can override one of the defaults, which is the point of
/// being able to add them, while the address stays last where the browser expects it.
pub fn chromium_args_with(
    profile: &std::path::Path,
    host: &str,
    port: u16,
    spki_pin: Option<&str>,
    url: &str,
    extra: &str,
) -> Vec<String> {
    let mut args = chromium_args(profile, host, port, spki_pin, url);
    let extra = crate::tokenize::tokenize(extra);
    if extra.is_empty() {
        return args;
    }
    // the `--` terminator and address stay last: extra flags go in front of them
    if args.len() >= 2 {
        if let (Some(url_arg), Some(sep_arg)) = (args.pop(), args.pop()) {
            args.extend(extra);
            args.push(sep_arg);
            args.push(url_arg);
            return args;
        }
    }
    args.extend(extra);
    args
}

/// Launch a browser using the proxy at host:port, opening `url`. With `spki_pin` (HTTPS
/// interception on), a Chromium-family browser trusts the root CA without installing it.
/// Returns a message for the event log.
/// Launch the browser Settings asks for, or whichever one is found when it asks for none.
///
/// A browser named in Settings is run as a Chromium-family browser: that is the family whose
/// flags this app knows how to set, and a custom build is nearly always one of them. When no
/// binary is named, discovery works as before and a non-Chromium browser is set up through
/// its own profile file instead.
pub fn open_with(host: &str, port: u16, url: &str, spki_pin: Option<&str>, settings: &BrowserProfile) -> Result<String, String> {
    let browsers = installed();
    // a browser named in Settings is used whatever its family; Firefox is told apart by its
    // name, since it is set up through a profile file rather than flags
    let chosen = match settings.binary.trim() {
        "" => None,
        path => Some(("the browser set in Settings".to_string(), PathBuf::from(path))),
    };
    let chosen_firefox = chosen.as_ref().filter(|(_, b)| is_firefox(b)).map(|(_, b)| b.clone());
    let chosen = chosen.filter(|(_, b)| !is_firefox(b));
    let found = if chosen_firefox.is_some() { None } else { preferred_chromium(&browsers) };
    if let Some((name, bin)) = chosen.or(found) {
        // a profile named in Settings is kept as it is; otherwise the managed one is used
        let profile = match settings.chosen_profile() {
            Some(dir) => dir,
            None => profile_dir("chromium"),
        };
        crate::paths::create_private_dir(&profile).map_err(|e| e.to_string())?; // cookies and sessions: owner-only
        let mut child = Command::new(&bin)
            .args(chromium_args_with(&profile, host, port, spki_pin, url, &settings.extra_args))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Couldn't start {name}: {e}"))?;
        // Reap the child asynchronously so closed browsers don't stay zombie processes on Unix.
        let _ = std::thread::Builder::new().name("browser-reap".into()).spawn(move || { let _ = child.wait(); });
        return Ok(match spki_pin {
            Some(pin) => format!("Opened {name} with an isolated profile, using the proxy at {host}:{port}, trusting the root CA by its SPKI pin {pin}. \
                (If {name} was already open with this profile, close it first: a running instance keeps its old settings.)"),
            None => format!("Opened {name} with an isolated profile, using the proxy at {host}:{port}"),
        });
    }
    let firefox = chosen_firefox.or_else(|| browsers.iter().find(|(_, _, chromium)| !*chromium).map(|(_, b, _)| b.clone()));
    if let Some(bin) = firefox {
        let profile = match settings.chosen_profile() {
            Some(dir) => dir,
            None => profile_dir("firefox"),
        };
        crate::paths::create_private_dir(&profile).map_err(|e| e.to_string())?; // cookies and sessions: owner-only
        let prefs = firefox_user_js(host, port)?;
        std::fs::write(profile.join("user.js"), prefs).map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&bin);
        cmd.arg("-no-remote").arg("-profile").arg(&profile);
        let extra = crate::tokenize::tokenize(&settings.extra_args);
        if !extra.is_empty() {
            cmd.args(extra);
        }
        let mut child = cmd
            .arg("--")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Couldn't start Firefox: {e}"))?;
        let _ = std::thread::Builder::new().name("browser-reap".into()).spawn(move || { let _ = child.wait(); });
        let note = if spki_pin.is_some() {
            " Firefox can't be told to trust the root CA from the command line: import the exported certificate in its settings (Certificates > Authorities) to use HTTPS interception."
        } else {
            ""
        };
        return Ok(format!("Opened Firefox with an isolated profile, using the proxy at {host}:{port}.{note}"));
    }
    Err(format!(
        "No supported browser found (Chromium, Chrome, Brave, Edge, Vivaldi or Firefox). \
         Set your browser's HTTP and HTTPS proxy to {host}:{port} instead."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_table;

    #[test]
    fn windows_install_locations() {
        use std::ffi::OsString;
        let env = |k: &str| match k {
            "ProgramFiles" => Some(OsString::from(r"D:\Apps")),
            "LOCALAPPDATA" => Some(OsString::from(r"C:\Users\ana\AppData\Local")),
            _ => None,
        };
        let c = windows_candidates(&env);
        let paths: Vec<String> = c.iter().map(|(_, p)| p.display().to_string().replace('/', "\\")).collect();
        // every location you'd expect, built from the variables or the usual defaults
        for want in [r"D:\Apps\Google\Chrome\Application\chrome.exe",
                     r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                     r"C:\Users\ana\AppData\Local\Google\Chrome\Application\chrome.exe",
                     r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                     r"D:\Apps\Microsoft\Edge\Application\msedge.exe",
                     r"D:\Apps\Mozilla Firefox\firefox.exe"] {
            assert!(paths.iter().any(|p| p == want), "{want} in {paths:?}");
        }
        // Firefox comes after every Chromium-family candidate
        let first_ff = c.iter().position(|(n, _)| *n == "firefox").unwrap();
        assert!(c[..first_ff].iter().all(|(n, _)| *n != "firefox") && c[first_ff..].iter().all(|(n, _)| *n == "firefox"));
        // no LOCALAPPDATA: no per-user entries
        assert!(windows_candidates(&|_: &str| None).iter().all(|(_, p)| p.display().to_string().starts_with(r"C:\Program Files")));
    }

    #[test]
    fn chromium_flags() {
        let p = std::path::Path::new("/tmp/profile");
        let with = chromium_args(p, "127.0.0.1", 8080, Some("AbC+/x="), "about:blank");
        for want in [
            "--user-data-dir=/tmp/profile",
            "--proxy-server=http://127.0.0.1:8080",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-domain-reliability",
            "--disable-client-side-phishing-detection",
            "--disable-component-extensions-with-background-pages",
            "--disable-default-apps",
            "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,AutofillServerCommunication,AccountConsistency",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-search-engine-choice-screen",
            "--simulate-outdated-no-au=Tue, 31 Dec 2099 23:59:59 GMT",
            "--disable-signin-scoped-device-id",
            "--homepage=about:blank",
            "--ignore-certificate-errors-spki-list=AbC+/x=",
        ] {
            assert!(with.iter().any(|a| a == want), "{want}");
        }
        assert!(!with.iter().any(|a| a == "--ignore-certificate-errors"), "never the blanket flag");
        assert_eq!(with.last().unwrap(), "about:blank");
        let without = chromium_args(p, "127.0.0.1", 8080, None, "about:blank");
        assert!(!without.iter().any(|a| a.starts_with("--ignore-certificate-errors")));
    }

    /// The extra arguments from Settings go in after the app's own and before the address, so
    /// a flag given there can override one of the defaults and the address stays last.
    #[test]
    fn extra_arguments_go_in_before_the_address() {
        let profile = std::path::Path::new("/tmp/profile");
        let plain = chromium_args(profile, "127.0.0.1", 8080, None, "http://shop.test/");
        let with_extra = chromium_args_with(profile, "127.0.0.1", 8080, None, "http://shop.test/", "--window-size=1280,900 --incognito");

        assert!(with_extra.len() == plain.len() + 2, "two flags were added");
        assert_eq!(with_extra.last().map(String::as_str), Some("http://shop.test/"), "the address is still last");
        assert_eq!(with_extra[with_extra.len() - 2], "--", "option terminator precedes address");
        let at = with_extra.iter().position(|a| a == "--window-size=1280,900").expect("the flag is there");
        assert!(at < with_extra.len() - 2, "and it comes before the terminator and address");
        assert_eq!(with_extra[at + 1], "--incognito", "in the order they were written");
        // nothing was lost from the app's own flags
        for arg in &plain {
            assert!(with_extra.contains(arg), "{arg} survived");
        }

        // no extra arguments means exactly what it meant before
        assert_eq!(chromium_args_with(profile, "127.0.0.1", 8080, None, "http://shop.test/", "   "), plain);
    }

    #[test]
    fn firefox_user_js_escapes_and_validates_host_and_ipv6_brackets_chromium() {
        let js = firefox_user_js("127.0.0.1", 8080).unwrap();
        assert!(js.contains("user_pref(\"network.proxy.http\", \"127.0.0.1\");"));
        assert!(firefox_user_js("127.0.0.1\");evil()//", 8080).unwrap().contains("\\\""));
        assert!(firefox_user_js("127.0.0.1\nuser_pref(\"x\", true);", 8080).is_err());
        let args = chromium_args(std::path::Path::new("/tmp/p"), "::1", 8080, None, "-flag");
        assert!(args.iter().any(|a| a == "--proxy-server=http://[::1]:8080"), "{args:?}");
        assert_eq!(args[args.len() - 2], "--");
        assert_eq!(args[args.len() - 1], "-flag");
    }

    /// An argument with a space in it is one argument when quoted, and a value that looks like
    /// shell punctuation stays inside it: the browser is started directly, not through a shell.
    #[test]
    fn a_quoted_extra_argument_stays_one_argument() {
        let profile = std::path::Path::new("/tmp/profile");
        let args = chromium_args_with(
            profile,
            "127.0.0.1",
            8080,
            None,
            "about:blank",
            r#"--user-agent="Mozilla/5.0 (Test; rv:1)" --host-rules='MAP * 127.0.0.1'"#,
        );
        assert!(args.iter().any(|a| a == "--user-agent=Mozilla/5.0 (Test; rv:1)"), "{args:?}");
        assert!(args.iter().any(|a| a == "--host-rules=MAP * 127.0.0.1"), "{args:?}");
    }

    /// The pin and the proxy are still set when extra arguments are given, so configuring the
    /// browser cannot quietly turn interception off.
    #[test]
    fn the_proxy_and_the_pin_survive_extra_arguments() {
        let args = chromium_args_with(std::path::Path::new("/tmp/p"), "10.0.0.2", 9999, Some("abc123"), "about:blank", "--foo");
        assert!(args.iter().any(|a| a == "--proxy-server=http://10.0.0.2:9999"), "{args:?}");
        assert!(args.iter().any(|a| a == "--ignore-certificate-errors-spki-list=abc123"), "{args:?}");
        assert!(args.iter().any(|a| a.starts_with("--user-data-dir=")), "{args:?}");
        assert!(!args.iter().any(|a| a == "--ignore-certificate-errors"), "never the blanket one");
    }

    /// What the profile settings resolve to: the page to open, and whether a folder was chosen.
    #[test]
    fn the_profile_settings_resolve_matrix() {
        let cases: [(&str, &str, &str, bool); 5] = [
            ("nothing set", "", "", false),
            ("a page set", "http://shop.test/", "", false),
            ("a page of spaces", "   ", "", false),
            ("a folder set", "", "/tmp/keep", true),
            ("both set", "http://shop.test/", "/tmp/keep", true),
        ];
        assert_table!(cases, |idx, (what, url, dir, folder)| {
            let p = BrowserProfile { start_url: url.into(), profile_dir: dir.into(), ..Default::default() };
            let want_url = if url.trim().is_empty() { DEFAULT_START_URL } else { url };
            assert_eq!(p.url(), want_url, "case #{idx} ({what}): the page");
            assert_eq!(p.chosen_profile().is_some(), folder, "case #{idx} ({what}): the folder");
        });
    }

    #[test]
    fn firefox_is_told_from_chromium_by_its_name() {
        assert!(is_firefox(std::path::Path::new("/usr/bin/firefox-esr")));
        assert!(is_firefox(std::path::Path::new(r"C:\Program Files\Mozilla Firefox\firefox.exe")));
        assert!(!is_firefox(std::path::Path::new("/usr/bin/chromium")));
        let mac = macos_candidates(std::path::Path::new("/Users/u"));
        assert!(mac.iter().any(|(n, p)| *n == "chrome" && p.ends_with("Google Chrome.app/Contents/MacOS/Google Chrome")));
    }

    #[test]
    fn preferred_chromium_chooses_native_chrome_over_snap_chromium() {
        let both = vec![
            ("chromium".to_string(), PathBuf::from("/snap/bin/chromium"), true),
            ("google-chrome-stable".to_string(), PathBuf::from("/usr/bin/google-chrome-stable"), true),
            ("firefox".to_string(), PathBuf::from("/usr/bin/firefox"), false),
        ];
        assert_eq!(
            preferred_chromium(&both),
            Some(("google-chrome-stable".to_string(), PathBuf::from("/usr/bin/google-chrome-stable")))
        );

        let only_chromium = vec![
            ("chromium".to_string(), PathBuf::from("/usr/bin/chromium"), true),
            ("firefox".to_string(), PathBuf::from("/usr/bin/firefox"), false),
        ];
        assert_eq!(
            preferred_chromium(&only_chromium),
            Some(("chromium".to_string(), PathBuf::from("/usr/bin/chromium")))
        );

        let only_firefox = vec![("firefox".to_string(), PathBuf::from("/usr/bin/firefox"), false)];
        assert_eq!(preferred_chromium(&only_firefox), None);
    }
}
