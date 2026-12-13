//! Rules and numbers taken from the original (see MECHANICS.md for sources).

/// Proxy listener: loopback_only, port 8080.
pub const PROXY_HOST: &str = "127.0.0.1";
pub const PROXY_PORT: u16 = 8080;
/// enable_proxy_interception_at_startup = never.
pub const INTERCEPT_AT_STARTUP: bool = false;
/// Request intercept rule: file extension does not match these.
pub const SKIP_EXTENSIONS: [&str; 14] =
    ["gif", "jpg", "jpeg", "png", "webp", "avif", "css", "js", "ico", "svg", "eot", "woff", "woff2", "ttf"];

/// Repeater: follow_redirections = never.
pub const REPEATER_FOLLOW_REDIRECTS: bool = false;

/// Default resource pool.
pub const POOL_CONCURRENT_LIMIT: usize = 10;

/// Scanner crawl limits (CrawlDefaults.json crawler.*).
pub const CRAWL_MAX_LINK_DEPTH: usize = 4;
pub const CRAWL_MAX_UNIQUE_LOCATIONS: usize = 1500;
pub const CRAWL_MAX_TIME_MIN: u64 = 150;
/// Audit (AuditDefaults.json scanner.audit_optimization): the scanner follows redirects.
pub const AUDIT_FOLLOW_REDIRECTS: bool = true;



/// Organizer default display filter (ProjectDefaults.json organiser.display_filter.by_file_extension.hide_items).
pub const ORGANIZER_HIDE_EXTENSIONS: [&str; 10] =
    ["js", "gif", "jpg", "png", "ico", "css", "woff", "woff2", "ttf", "svg"];

/// Sequencer live capture.
pub const SEQUENCER_THREADS: usize = 5;

/// How many recorded requests the traffic store keeps. Once it is full the oldest go first,
/// so a capture left running for hours costs a bounded amount of memory instead of growing
/// until there is none left.
pub const MAX_RECORDED_REQUESTS: usize = 50_000;

/// Settings > Proxy > Storage and limits. The ranges a hand-edited settings file is brought
/// into: small enough to be useful on a short engagement, large enough not to throw away
/// evidence on a long one.
pub const ENTRY_LIMIT_RANGE: std::ops::RangeInclusive<usize> = 1_000..=500_000;
/// How much of one body is read and kept, in KiB.
pub const BODY_LIMIT_KIB_RANGE: std::ops::RangeInclusive<usize> = 64..=102_400;
pub const DEFAULT_BODY_LIMIT_KIB: usize = 10 * 1024;
/// How much of a message an editor lays out before showing it cut short, in KiB.
pub const DISPLAY_LIMIT_KIB_RANGE: std::ops::RangeInclusive<usize> = 32..=4_096;
pub const DEFAULT_DISPLAY_LIMIT_KIB: usize = 256;

/// `SKIP_EXTENSIONS` as the editable list a new project starts with.
pub fn default_skip_extensions() -> Vec<String> {
    SKIP_EXTENSIONS.iter().map(|s| s.to_string()).collect()
}

/// Would the request rule intercept this path? Not when its file extension is in `skip`
/// (compared without case; a leading dot in the list is ignored).
pub fn would_intercept(path: &str, skip: &[String]) -> bool {
    let file = path.split(['?', '#']).next().unwrap_or("");
    let last = file.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, ext)) => !skip.iter().any(|s| s.trim().trim_start_matches('.').eq_ignore_ascii_case(ext)),
        None => true,
    }
}

/// Default monospace editor font size in logical points.
pub const DEFAULT_EDITOR_FONT: f32 = 12.5;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_table;

    /// The skip list keeps static files out of Intercept: matched by the path's extension,
    /// without case, with or without a leading dot in the list, and ignoring the query. The
    /// conditions the history filter takes are tested with the filter language (`filter.rs`).
    #[test]
    fn would_intercept_matrix() {
        let default_skip = default_skip_extensions();
        let custom_skip = vec![".json".to_string(), "js".to_string()];
        let cases: Vec<(&str, &str, Vec<String>, bool)> = vec![
            ("default skip list ignores uppercase .PNG with query string", "/assets/logo.PNG?v=1", default_skip.clone(), false),
            ("default skip list intercepts extensionless /v1/users path", "/v1/users?active=1", default_skip.clone(), true),
            ("default skip list intercepts .json path", "/a/data.json", default_skip, true),
            ("custom skip list with leading dot (.json) skips /a/data.json", "/a/data.json", custom_skip.clone(), false),
            ("custom skip list without .png intercepts /assets/logo.PNG", "/assets/logo.PNG?v=1", custom_skip, true),
            ("empty skip list intercepts every file extension", "/assets/logo.PNG?v=1", vec![], true),
        ];
        assert_table!(cases, |idx, (name, path, skip, expected)| {
            assert_eq!(would_intercept(path, &skip), expected, "case #{idx} ({name})");
        });
    }
}
