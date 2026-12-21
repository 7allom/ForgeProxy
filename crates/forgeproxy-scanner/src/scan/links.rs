use super::*;

/// Every link (href and src attributes, quoted or not, in any letter case, and meta-refresh
/// targets) in a page, resolved against `base` -- or against the page's `<base href>` when it
/// has one -- with entities decoded and dot segments folded. Any origin; the caller decides
/// which of them are fair game.
pub fn page_links(base: &str, body: &str) -> Vec<String> {
    let low = body.to_ascii_lowercase();
    // the value of an attribute starting at byte `at` (just after its `=`)
    let value_at = |at: usize| -> Option<&str> {
        let rest = body[at..].trim_start();
        let first = rest.chars().next()?;
        if first == '"' || first == '\'' {
            let inner = &rest[1..];
            Some(&inner[..inner.find(first)?])
        } else {
            Some(&rest[..rest.find(|c: char| c.is_whitespace() || c == '>').unwrap_or(rest.len())])
        }
    };
    // a <base href> moves where relative links point
    let base_owned;
    let base = match low.find("<base").and_then(|t| low[t..].find("href=").map(|h| t + h + 5)).and_then(value_at) {
        Some(b) => {
            base_owned = crate::crawler::resolve_url(base, b).unwrap_or_else(|| base.to_string());
            base_owned.as_str()
        }
        None => base,
    };
    let mut out: Vec<String> = Vec::new();
    for key in ["href", "src", "data-url"] {
        let mut from = 0;
        while let Some(i) = low[from..].find(key) {
            let at = from + i;
            from = at + key.len();
            // an attribute name of its own, not the tail of `data-src` or `xhref`...
            if !low[..at].ends_with(|c: char| c.is_whitespace()) {
                continue;
            }
            // ...followed by `=`, with or without spaces around it
            let after = &low[at + key.len()..];
            let gap = after.len() - after.trim_start().len();
            if !after[gap..].starts_with('=') {
                continue;
            }
            let Some(v) = value_at(at + key.len() + gap + 1) else { continue };
            if let Some(url) = crate::crawler::resolve_url(base, v) {
                if !out.contains(&url) {
                    out.push(url);
                }
            }
        }
    }
    // srcset="img-1x.png 1x, img-2x.png 2x"
    let mut from = 0;
    while let Some(i) = low[from..].find("srcset") {
        let at = from + i;
        from = at + 6;
        if !low[..at].ends_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let after = &low[at + 6..];
        let gap = after.len() - after.trim_start().len();
        if !after[gap..].starts_with('=') {
            continue;
        }
        let Some(v) = value_at(at + 6 + gap + 1) else { continue };
        for candidate in v.split(',') {
            let Some(raw) = candidate.split_whitespace().next() else { continue };
            if let Some(url) = crate::crawler::resolve_url(base, raw) {
                if !out.contains(&url) {
                    out.push(url);
                }
            }
        }
    }
    // <meta http-equiv="refresh" content="0; url=/next">
    let mut from = 0;
    while let Some(i) = low[from..].find("http-equiv") {
        let at = from + i;
        let end = low[at..].find('>').map_or(low.len(), |e| at + e);
        if low[at..end].contains("refresh") {
            if let Some(u) = low[at..end].find("url=") {
                let raw: String = body[at + u + 4..end].chars().take_while(|c| !matches!(c, '"' | '\'' | '>')).collect();
                if let Some(url) = crate::crawler::resolve_url(base, raw.trim()) {
                    if !out.contains(&url) {
                        out.push(url);
                    }
                }
            }
        }
        from = end;
    }
    for url in extract_js_endpoints(base, body) {
        if !out.contains(&url) {
            out.push(url);
        }
    }
    out
}

pub use crate::http::extract_js_endpoints;

/// Parse a `robots.txt` body for an origin, returning `(discovered_urls, sitemap_urls)`.
pub fn parse_robots_txt(origin: &str, body: &str) -> (Vec<String>, Vec<String>) {
    let base = origin.trim_end_matches('/');
    let mut urls = Vec::new();
    let mut sitemaps = Vec::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("sitemap") {
            if let Some(u) = crate::crawler::resolve_url(&format!("{base}/"), v) {
                if !sitemaps.contains(&u) {
                    sitemaps.push(u);
                }
            }
        } else if k.eq_ignore_ascii_case("disallow") || k.eq_ignore_ascii_case("allow") {
            // Strip wildcard suffixes so `/admin/*` still seeds `/admin/`
            let cleaned = v.split('*').next().unwrap_or("").trim_end_matches('$');
            if cleaned.starts_with('/') && cleaned.len() > 1 {
                if let Some(u) = crate::crawler::resolve_url(&format!("{base}/"), cleaned) {
                    if !urls.contains(&u) {
                        urls.push(u);
                    }
                }
            }
        }
    }
    (urls, sitemaps)
}

/// Parse a `sitemap.xml` (or sitemap index) body and return all `<loc>...</loc>` URLs.
pub fn parse_sitemap_xml(origin: &str, body: &str) -> Vec<String> {
    let base = format!("{}/", origin.trim_end_matches('/'));
    let low = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = low[from..].find("<loc>") {
        let start = from + rel + 5;
        let Some(end_rel) = low[start..].find("</loc>") else { break };
        let raw = body[start..start + end_rel]
            .trim()
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">");
        if let Some(u) = crate::crawler::resolve_url(&base, &raw) {
            if !out.contains(&u) {
                out.push(u);
            }
        }
        from = start + end_rel + 6;
    }
    out
}

/// Links in a page on the same scheme, host and port as `base` (compared parsed, not as text: a
/// look-alike host or a `user@` prefix doesn't count), fragment dropped.
pub fn extract_links(base: &str, body: &str) -> Vec<String> {
    let Some(base_origin) = origin_of_url(base) else { return Vec::new() };
    let mut out = Vec::new();
    for link in page_links(base, body) {
        let link = link.split('#').next().unwrap_or(&link).to_string();
        if origin_of_url(&link).as_ref() == Some(&base_origin) && !out.contains(&link) {
            out.push(link);
        }
    }
    out
}

