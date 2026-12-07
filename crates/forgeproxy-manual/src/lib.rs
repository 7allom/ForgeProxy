//! Bundled offline user manual for ForgeProxy.
//!
//! Chapters in `docs/manual/src/` are rendered to static HTML at build time and
//! embedded into the binary so the manual opens locally without network access
//! or a local HTTP server.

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

/// 8-hex-character SHA-256 prefix over every embedded `(path, bytes)` pair.
pub fn fingerprint() -> &'static str {
    FINGERPRINT
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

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

                // Strip query string if present.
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
                // Check <link ... rel="stylesheet" ... href="http...">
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
}
