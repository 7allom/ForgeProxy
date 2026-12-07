//! Bundled offline user manual for ForgeProxy.
//!
//! Chapters in `docs/manual/src/` are rendered to static HTML at build time and
//! embedded into the binary so the manual opens locally without network access
//! or a local HTTP server.

use forgeproxy_core::paths;
use std::fmt::Write as _;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const COMPLETE_STAMP: &str = ".complete";

/// A single rendered or static asset embedded in the binary.
#[derive(Debug, Clone, Copy)]
pub struct File {
    pub path: &'static str,
    pub bytes: &'static [u8],
}

include!(concat!(env!("OUT_DIR"), "/manual_files.rs"));

/// Every embedded file in the manual site, sorted by relative path.
pub fn files() -> &'static [File] {
    FILES
}

/// UTF-8 HTML contents of `<slug>.html`, where `slug` is a chapter file stem
/// (for example `"index"`, `"cli"`, or `"proxy"`).
pub fn page(slug: &str) -> Option<&'static str> {
    if slug.is_empty() || slug.contains('/') || slug.contains('\\') || slug.contains("..") {
        return None;
    }
    let target = format!("{slug}.html");
    let file = files().iter().find(|f| f.path == target)?;
    std::str::from_utf8(file.bytes).ok()
}

/// Sorted list of available chapter page slugs (file stems of top-level `.html` pages).
pub fn slugs() -> Vec<&'static str> {
    files()
        .iter()
        .filter_map(|f| {
            if f.path.contains('/') {
                None
            } else {
                f.path.strip_suffix(".html")
            }
        })
        .collect()
}

/// 8-hex-character SHA-256 prefix over every embedded `(path, bytes)` pair.
pub fn fingerprint() -> &'static str {
    FINGERPRINT
}

fn version_dir_name() -> String {
    format!("{}-{}", env!("CARGO_PKG_VERSION"), fingerprint())
}

fn refuse_symlink_dir(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::other(format!(
            "{} is a symbolic link; refusing to use as manual directory",
            path.display()
        ))),
        Ok(m) if !m.is_dir() => Err(io::Error::other(format!(
            "{} exists but is not a directory",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn validate_rel_path(rel: &str) -> io::Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid manual file path {rel:?}: must be relative"),
        ));
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid manual file path {rel:?}: disallowed path component"),
                ));
            }
        }
    }
    Ok(())
}

fn is_complete(dir: &Path) -> io::Result<bool> {
    let stamp = dir.join(COMPLETE_STAMP);
    match std::fs::symlink_metadata(&stamp) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::other(format!(
            "{} is a symbolic link; refusing to trust manual stamp",
            stamp.display()
        ))),
        Ok(m) => Ok(m.is_file()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Write the embedded manual site into `root/manual/<version>-<fingerprint>/`
/// and return that directory path.
///
/// If a complete installation already exists, this returns immediately without
/// rewriting any files. Otherwise it writes into a private sibling staging
/// directory, writes a `.complete` stamp, renames it atomically into place, and
/// best-effort prunes older version directories.
pub fn install(root: &Path) -> io::Result<PathBuf> {
    refuse_symlink_dir(root)?;
    let manual_root = root.join("manual");
    refuse_symlink_dir(&manual_root)?;
    paths::create_private_dir(&manual_root)?;

    let dir_name = version_dir_name();
    let target = manual_root.join(&dir_name);
    refuse_symlink_dir(&target)?;
    if target.exists() && is_complete(&target)? {
        prune_old_versions(&manual_root, &dir_name);
        return Ok(target);
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = manual_root.join(format!(".{dir_name}.tmp-{}-{seq}", std::process::id()));
    if staging.exists() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    paths::create_private_dir(&staging)?;

    let write_res: io::Result<()> = (|| {
        for file in files() {
            validate_rel_path(file.path)?;
            let dest = staging.join(file.path);
            if let Some(parent) = dest.parent() {
                if parent != staging {
                    paths::create_private_dir(parent)?;
                }
            }
            paths::refuse_symlink(&dest)?;
            std::fs::write(&dest, file.bytes).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to write manual asset {}: {e}", dest.display()),
                )
            })?;
        }
        let stamp = staging.join(COMPLETE_STAMP);
        paths::refuse_symlink(&stamp)?;
        std::fs::write(&stamp, fingerprint().as_bytes()).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to write manual stamp {}: {e}", stamp.display()),
            )
        })?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }

    // Re-check target before replacing. If an incomplete directory exists, remove it.
    refuse_symlink_dir(&target)?;
    if target.exists() {
        if is_complete(&target)? {
            let _ = std::fs::remove_dir_all(&staging);
            prune_old_versions(&manual_root, &dir_name);
            return Ok(target);
        }
        std::fs::remove_dir_all(&target).map_err(|e| {
            let _ = std::fs::remove_dir_all(&staging);
            io::Error::new(
                e.kind(),
                format!(
                    "failed to remove incomplete manual directory {}: {e}",
                    target.display()
                ),
            )
        })?;
    }

    if let Err(rename_err) = std::fs::rename(&staging, &target) {
        let _ = std::fs::remove_dir_all(&staging);
        // Another instance may have won the race and completed the rename.
        if target.exists() && is_complete(&target).unwrap_or(false) {
            prune_old_versions(&manual_root, &dir_name);
            return Ok(target);
        }
        return Err(io::Error::new(
            rename_err.kind(),
            format!(
                "failed to finalize manual directory {}: {rename_err}",
                target.display()
            ),
        ));
    }

    prune_old_versions(&manual_root, &dir_name);
    Ok(target)
}

fn prune_old_versions(manual_root: &Path, keep: &str) {
    let Ok(entries) = std::fs::read_dir(manual_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == keep || name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
}

fn install_first_writable(roots: &[PathBuf]) -> io::Result<PathBuf> {
    let mut last_err: Option<io::Error> = None;
    for root in roots {
        match install(root) {
            Ok(dir) => return Ok(dir),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("no candidate manual install roots provided")))
}

/// Install the manual into the default user data directory, falling back to
/// the system temporary directory if the data directory is not writable.
pub fn install_default() -> io::Result<PathBuf> {
    let roots = [paths::data_dir(), std::env::temp_dir().join("forgeproxy")];
    install_first_writable(&roots)
}

/// Convert a local filesystem path into a percent-encoded `file://` URL.
pub fn file_url(path: &Path) -> String {
    file_url_for(&path.to_string_lossy(), std::env::consts::OS)
}

/// OS-parameterised pure helper for [`file_url`].
pub fn file_url_for(path: &str, os: &str) -> String {
    let (prefix, normalized): (&str, String) = if os == "windows" {
        let stripped = path.strip_prefix(r"\\?\").unwrap_or(path);
        let slashes = stripped.replace('\\', "/");
        if slashes.starts_with('/') {
            ("file://", slashes)
        } else {
            ("file:///", slashes)
        }
    } else {
        ("file://", path.to_string())
    };

    let mut out = String::with_capacity(prefix.len() + normalized.len() + 16);
    out.push_str(prefix);
    for &b in normalized.as_bytes() {
        let unreserved =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if unreserved {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Open a URL (typically a `file://` URL from [`file_url`]) in the default browser.
pub fn open_url(url: &str) -> io::Result<()> {
    webbrowser::open(url)
}

/// Install the manual locally and open `slug` (or `index` when `None`) in the
/// user's default web browser. Returns the local HTML file path on success.
pub fn open(slug: Option<&str>) -> Result<PathBuf, String> {
    open_with(slug, open_url)
}

/// Testable implementation of [`open`] accepting a custom browser launcher.
pub fn open_with(
    slug: Option<&str>,
    launch: impl FnOnce(&str) -> io::Result<()>,
) -> Result<PathBuf, String> {
    let page_slug = match slug {
        Some(s) => {
            if page(s).is_none() {
                return Err(format!("unknown manual page {s:?}"));
            }
            s
        }
        None => "index",
    };

    let dir = install_default().map_err(|e| format!("failed to install offline manual: {e}"))?;
    let file_path = dir.join(format!("{page_slug}.html"));
    let url = file_url(&file_path);

    launch(&url).map_err(|e| {
        format!(
            "failed to open manual in browser ({e}); open {} manually",
            file_path.display()
        )
    })?;
    Ok(file_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn temp_test_dir(label: &str) -> PathBuf {
        static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forgeproxy-manual-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_site_has_an_index_and_search() {
        let paths: HashSet<&str> = files().iter().map(|f| f.path).collect();
        assert!(paths.contains("index.html"), "missing index.html");
        assert!(paths.contains("searchindex.js"), "missing searchindex.js");
        assert!(page("index").is_some(), "page(\"index\") returned None");
        assert_eq!(fingerprint().len(), 8);
        assert!(fingerprint().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn every_internal_link_and_anchor_resolves() {
        let by_path: std::collections::HashMap<&str, &str> = files()
            .iter()
            .filter(|f| f.path.ends_with(".html"))
            .filter_map(|f| std::str::from_utf8(f.bytes).ok().map(|s| (f.path, s)))
            .collect();

        for (src_path, html) in &by_path {
            let mut rest = *html;
            while let Some(pos) = rest.find("href=\"") {
                rest = &rest[pos + 6..];
                let Some(end) = rest.find('"') else {
                    break;
                };
                let href = &rest[..end];
                rest = &rest[end + 1..];

                if href.is_empty()
                    || href.starts_with("http://")
                    || href.starts_with("https://")
                    || href.starts_with("mailto:")
                    || href.starts_with("javascript:")
                {
                    continue;
                }

                let href = href.split('?').next().unwrap_or(href);
                if let Some((file_part, anchor)) = href.split_once('#') {
                    let target_path = if file_part.is_empty() {
                        *src_path
                    } else {
                        file_part
                    };
                    if !target_path.ends_with(".html") {
                        continue;
                    }
                    let target_html = by_path.get(target_path).unwrap_or_else(|| {
                        panic!("{src_path}: broken link target {href} (missing {target_path})")
                    });
                    if !anchor.is_empty() {
                        let id_attr = format!("id=\"{anchor}\"");
                        assert!(
                            target_html.contains(&id_attr),
                            "{src_path}: broken anchor {href} ({id_attr} not found in {target_path})"
                        );
                    }
                } else if href.ends_with(".html") {
                    assert!(
                        by_path.contains_key(href),
                        "{src_path}: broken link target {href}"
                    );
                }
            }
        }
    }

    #[test]
    fn nothing_loads_from_the_network() {
        for file in files() {
            let is_text = file.path.ends_with(".html")
                || file.path.ends_with(".css")
                || file.path.ends_with(".js");
            if !is_text {
                continue;
            }
            let text = std::str::from_utf8(file.bytes)
                .unwrap_or_else(|e| panic!("{} is not valid UTF-8: {e}", file.path));
            let lower = text.to_ascii_lowercase();
            assert!(
                !lower.contains("src=\"http"),
                "{}: contains remote src=\"http",
                file.path
            );
            assert!(
                !lower.contains("@import url(http")
                    && !lower.contains("@import url(\"http")
                    && !lower.contains("@import url('http"),
                "{}: contains remote @import",
                file.path
            );
            assert!(
                !lower.contains("url(http")
                    && !lower.contains("url(\"http")
                    && !lower.contains("url('http"),
                "{}: contains remote url(http",
                file.path
            );
            if file.path.ends_with(".html") {
                for tag in lower.split('<') {
                    if tag.starts_with("link") && tag.contains("stylesheet") {
                        assert!(
                            !tag.contains("href=\"http") && !tag.contains("href='http"),
                            "{}: contains remote stylesheet link",
                            file.path
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_site_stays_small() {
        let total: usize = files().iter().map(|f| f.bytes.len()).sum();
        assert!(
            total < 1536 * 1024,
            "embedded manual site is {total} bytes, exceeding 1.5 MiB budget"
        );
    }

    #[test]
    fn files_are_sorted_and_unique() {
        let paths: Vec<&str> = files().iter().map(|f| f.path).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(paths, sorted, "FILES must be sorted and unique");
    }

    #[test]
    fn install_writes_every_file() {
        let root = temp_test_dir("writes-every-file");
        let installed = install(&root).unwrap();
        assert!(installed.join(COMPLETE_STAMP).is_file());
        for file in files() {
            let on_disk = std::fs::read(installed.join(file.path)).unwrap();
            assert_eq!(on_disk, file.bytes, "mismatch for {}", file.path);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn second_install_writes_nothing() {
        let root = temp_test_dir("second-install");
        let installed = install(&root).unwrap();
        let index = installed.join("index.html");
        std::fs::remove_file(&index).unwrap();
        assert!(!index.exists());
        let again = install(&root).unwrap();
        assert_eq!(installed, again);
        assert!(
            !index.exists(),
            "second install should not rewrite when .complete exists"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_without_the_stamp_is_rewritten() {
        let root = temp_test_dir("without-stamp");
        let installed = install(&root).unwrap();
        std::fs::remove_file(installed.join(COMPLETE_STAMP)).unwrap();
        std::fs::remove_file(installed.join("index.html")).unwrap();
        let reinstalled = install(&root).unwrap();
        assert_eq!(installed, reinstalled);
        assert!(reinstalled.join(COMPLETE_STAMP).is_file());
        assert!(reinstalled.join("index.html").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn older_versions_are_pruned() {
        let root = temp_test_dir("prune-old");
        let old = root.join("manual").join("0.0.1-deadbeef");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("index.html"), b"old").unwrap();

        let installed = install(&root).unwrap();
        assert!(installed.is_dir());
        assert!(!old.exists(), "older version folder should be pruned");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_manual_dir_is_refused() {
        let root = temp_test_dir("symlink-refused");
        let real_target = root.join("elsewhere");
        std::fs::create_dir_all(&real_target).unwrap();
        std::os::unix::fs::symlink(&real_target, root.join("manual")).unwrap();

        let err = install(&root).unwrap_err();
        assert!(
            err.to_string().contains("symbolic link"),
            "expected symlink refusal, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_url_for_encodes_spaces() {
        assert_eq!(
            file_url_for("/home/a/Craft Anything/x.html", "linux"),
            "file:///home/a/Craft%20Anything/x.html"
        );
    }

    #[test]
    fn file_url_for_windows_paths() {
        assert_eq!(
            file_url_for(r"C:\Users\a b\x.html", "windows"),
            "file:///C:/Users/a%20b/x.html"
        );
    }

    #[test]
    fn file_url_for_non_ascii() {
        assert_eq!(
            file_url_for("/tmp/é.html", "linux"),
            "file:///tmp/%C3%A9.html"
        );
    }

    #[test]
    fn open_with_reports_launch_failure_with_path() {
        let err = open_with(Some("index"), |_url| {
            Err(io::Error::new(io::ErrorKind::NotFound, "no browser found"))
        })
        .unwrap_err();
        assert!(err.contains("no browser found"), "missing cause: {err}");
        assert!(err.contains("index.html"), "missing path: {err}");
    }

    #[test]
    fn open_with_unknown_slug_is_an_error() {
        let mut called = false;
        let err = open_with(Some("does-not-exist"), |_url| {
            called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(!called, "launcher must not be called for unknown slug");
        assert!(
            err.contains("does-not-exist"),
            "error should name slug: {err}"
        );
    }

    #[test]
    fn install_falls_back_when_first_root_is_unwritable() {
        let base = temp_test_dir("fallback-root");
        let blocker_file = base.join("not-a-dir");
        std::fs::write(&blocker_file, b"file").unwrap();
        let fallback_root = base.join("fallback");

        let installed = install_first_writable(&[blocker_file, fallback_root.clone()]).unwrap();
        assert!(installed.starts_with(&fallback_root));
        assert!(installed.join("index.html").is_file());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_forge_theme_is_applied() {
        let css_file = files()
            .iter()
            .find(|f| f.path == "theme/forge.css")
            .expect("theme/forge.css must be embedded");
        let index = page("index").expect("index.html must exist");
        assert!(
            index.contains("theme/forge.css"),
            "index.html must reference theme/forge.css"
        );
        let css = std::str::from_utf8(css_file.bytes).expect("forge.css must be UTF-8");
        let light_pos = css.find(".light").expect("forge.css must style .light");
        let navy_pos = css.find(".navy").expect("forge.css must style .navy");
        assert!(
            css[light_pos..].contains("--bg:"),
            "forge.css must define --bg under .light"
        );
        assert!(
            css[navy_pos..].contains("--bg:"),
            "forge.css must define --bg under .navy"
        );
    }

    #[test]
    fn theme_persists_across_file_urls_via_query_params() {
        let index = page("index").expect("index.html must exist");
        assert!(
            index.contains("URLSearchParams") && index.contains("__forgeUrlTheme"),
            "pages must restore theme/sidebar state from URL query params across file:// navigations"
        );
        assert!(
            index.contains("window.playground_copyable = true"),
            "code block copy buttons must be enabled"
        );
        let boot = files()
            .iter()
            .find(|f| f.path == "assets/search-boot.js")
            .expect("assets/search-boot.js must exist");
        let boot_js = std::str::from_utf8(boot.bytes).expect("search-boot.js must be UTF-8");
        assert!(
            boot_js.contains("mdbook-theme-list") && boot_js.contains("applyPrefsToHref"),
            "search-boot.js must propagate theme query params to internal .html links"
        );
    }
}
