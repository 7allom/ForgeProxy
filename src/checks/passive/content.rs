//! Passive checks on the subresources a page pulls in: mixed content on a secure page, external
//! scripts with no integrity guarantee, and active content framed in from another origin.

use crate::checks::PassiveCtx;
use crate::scan::{Confidence, Finding, MISSING_SRI, MIXED_CONTENT, UNTRUSTED_INCLUSION};

/// The host a subresource URL points at when it is on another origin than `page_host`; `None`
/// for a same-host or relative reference.
fn external_host(src: &str, page_host: &str) -> Option<String> {
    let src = src.trim();
    // Absolute or protocol-relative only; a relative reference is same-origin, so `None`.
    let rest = src
        .strip_prefix("https://")
        .or_else(|| src.strip_prefix("http://"))
        .or_else(|| src.strip_prefix("//"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    let page = page_host.split(':').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host == page {
        None
    } else {
        Some(host)
    }
}

/// The text of each HTML tag of the given name, from `<name` up to the next `>`.
fn tags<'a>(body: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}");
    let low = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut i = 0;
    while i < low.len() {
        let Some(rel) = low[i..].find(&open) else { break };
        let start = i + rel;
        let after = low.as_bytes().get(start + open.len()).copied();
        if !matches!(after, None | Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')) {
            i = start + open.len();
            continue;
        }
        let end = low[start..].find('>').map(|e| start + e + 1).unwrap_or(body.len());
        out.push(&body[start..end]);
        i = end;
    }
    out
}

/// The value of an attribute inside one tag's text, e.g. `src` or `integrity` (word-boundary checked
/// so `data-src=` does not match `src=`).
fn attr(tag: &str, name: &str) -> Option<String> {
    let low = tag.to_ascii_lowercase();
    let key = format!("{name}=");
    let mut from = 0;
    loop {
        let at = low[from..].find(&key)? + from;
        let before = tag[..at].chars().last();
        if at == 0 || before.is_some_and(|c| c.is_whitespace() || c == '<') {
            let rest = &tag[at + key.len()..];
            let rest = rest.trim_start();
            let (quote, body) = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => (Some(q), &rest[1..]),
                _ => (None, rest),
            };
            let end = match quote {
                Some(q) => body.find(q).unwrap_or(body.len()),
                None => body.find(|c: char| c.is_whitespace() || c == '>').unwrap_or(body.len()),
            };
            return Some(body[..end].to_string());
        }
        from = at + key.len();
    }
}

/// A secure page that loads a subresource over plain HTTP. Active content (scripts,
/// stylesheets, frames, objects) can rewrite the whole page and is blocked or tampered with;
/// passive content (images, media) is only replaced or upgraded by current browsers, so it is
/// reported at a lower severity.
pub fn mixed_content(ctx: &PassiveCtx) -> Vec<Finding> {
    if !ctx.secure {
        return Vec::new();
    }
    let insecure = |v: Option<String>| v.is_some_and(|u| u.trim().to_ascii_lowercase().starts_with("http://"));
    let mut active = Vec::new();
    let mut passive = Vec::new();
    for name in ["script", "iframe", "frame", "embed"] {
        for tag in tags(ctx.body, name) {
            if insecure(attr(tag, "src")) {
                active.push(attr(tag, "src").unwrap_or_default());
            }
        }
    }
    for tag in tags(ctx.body, "object") {
        if insecure(attr(tag, "data")) {
            active.push(attr(tag, "data").unwrap_or_default());
        }
    }
    for tag in tags(ctx.body, "link") {
        let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
        if rel.contains("stylesheet") && insecure(attr(tag, "href")) {
            active.push(attr(tag, "href").unwrap_or_default());
        }
    }
    for name in ["img", "audio", "video", "source", "track"] {
        for tag in tags(ctx.body, name) {
            let srcset_insecure = attr(tag, "srcset").is_some_and(|s| s.split(',').any(|c| c.trim().to_ascii_lowercase().starts_with("http://")));
            if insecure(attr(tag, "src")) || srcset_insecure {
                passive.push(attr(tag, "src").or_else(|| attr(tag, "srcset")).unwrap_or_default());
            }
        }
    }
    let (list, is_active) = if !active.is_empty() { (active, true) } else { (passive, false) };
    if list.is_empty() {
        return Vec::new();
    }
    let shown: Vec<String> = list.into_iter().take(3).collect();
    let mut f = Finding::new(
        MIXED_CONTENT,
        Confidence::Firm,
        ctx.host,
        ctx.path,
        &format!(
            "A page served over HTTPS loads {} over plain HTTP ({}). {}",
            if is_active { "active content (script, stylesheet or frame)" } else { "images or media" },
            shown.join(", "),
            if is_active {
                "A network attacker can tamper with it and take over the whole page."
            } else {
                "A network attacker can swap what is shown; current browsers upgrade or block much of this."
            }
        ),
    );
    if !is_active {
        f.severity = crate::scan::Severity::Low;
    }
    vec![f]
}

/// An external script loaded without a Subresource Integrity hash to pin its contents.
pub fn missing_sri(ctx: &PassiveCtx) -> Vec<Finding> {
    for tag in tags(ctx.body, "script") {
        if let Some(src) = attr(tag, "src") {
            if external_host(&src, ctx.host).is_some() && attr(tag, "integrity").is_none() {
                return vec![Finding::new(
                    MISSING_SRI,
                    Confidence::Firm,
                    ctx.host,
                    ctx.path,
                    "A script was loaded from another origin without a Subresource Integrity hash. If that \
                     origin is compromised it can serve altered code; add an integrity attribute to pin it.",
                )];
            }
        }
    }
    Vec::new()
}

/// Active content (a frame or embedded object) pulled in from an external origin.
pub fn untrusted_inclusion(ctx: &PassiveCtx) -> Vec<Finding> {
    for name in ["iframe", "object", "embed"] {
        for tag in tags(ctx.body, name) {
            let src = attr(tag, "src").or_else(|| attr(tag, "data"));
            if let Some(src) = src {
                if external_host(&src, ctx.host).is_some() {
                    return vec![Finding::new(
                        UNTRUSTED_INCLUSION,
                        Confidence::Firm,
                        ctx.host,
                        ctx.path,
                        "The page frames or embeds active content from another origin. Content from a third \
                         party can change under you; include only origins you control or trust.",
                    )];
                }
            }
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_host_tells_third_party_from_same_origin() {
        assert_eq!(external_host("/app.js", "a.test"), None);
        assert_eq!(external_host("https://a.test/x.js", "a.test"), None);
        assert_eq!(external_host("//cdn.other/x.js", "a.test").as_deref(), Some("cdn.other"));
        assert_eq!(external_host("http://other.test/x.js", "a.test").as_deref(), Some("other.test"));
    }

    #[test]
    fn attr_reads_quoted_and_unquoted_values() {
        assert_eq!(attr(r#"<script src="x.js" integrity="sha">"#, "src").as_deref(), Some("x.js"));
        assert_eq!(attr(r#"<script src="x.js" integrity="sha">"#, "integrity").as_deref(), Some("sha"));
        assert_eq!(attr("<script src=x.js >", "src").as_deref(), Some("x.js"));
        assert_eq!(attr("<script defer>", "src"), None);
    }

    #[test]
    fn stylesheets_count_as_active_mixed_content_and_images_as_passive() {
        let css = PassiveCtx::new("a.test", "/", true, "", r#"<link rel="stylesheet" href="http://cdn.test/a.css">"#);
        assert_eq!(mixed_content(&css)[0].severity, crate::scan::Severity::Medium);
        let img = PassiveCtx::new("a.test", "/", true, "", "<img src=http://cdn.test/a.png>");
        assert_eq!(mixed_content(&img)[0].severity, crate::scan::Severity::Low);
    }
}
