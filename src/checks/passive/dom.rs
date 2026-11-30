//! Client-side signals read from the scripts in a page: input that may flow into a dangerous
//! sink (DOM-based cross-site scripting), and a cross-document message handler that does not
//! check the sender's origin. Both are heuristics on the response text, so they are reported
//! tentatively -- a signpost to review the code, not proof of a flaw.

use crate::checks::PassiveCtx;
use crate::scan::{Confidence, Finding, DOM_XSS_SINK, POSTMESSAGE_NO_ORIGIN};

/// Places attacker-controllable input enters client-side script.
const SOURCES: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "document.url",
    "document.documenturi",
    "document.referrer",
    "window.name",
];

/// Places that turn a string into markup or code if fed unsanitised input.
const SINKS: &[&str] = &[
    ".innerhtml",
    ".outerhtml",
    "document.write",
    ".insertadjacenthtml",
    "eval(",
];

/// The bodies of a page's inline scripts, lower-cased; a response that is not markup (a script
/// file) is one script.
fn scripts(ctx: &PassiveCtx) -> Vec<String> {
    if !ctx.lbody.contains("<script") {
        return vec![ctx.lbody.clone()];
    }
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(open) = ctx.lbody[from..].find("<script") {
        let start = from + open;
        let Some(gt) = ctx.lbody[start..].find('>') else { break };
        let body_start = start + gt + 1;
        let end = ctx.lbody[body_start..].find("</script").map_or(ctx.lbody.len(), |e| body_start + e);
        out.push(ctx.lbody[body_start..end].to_string());
        from = end;
    }
    out
}

/// A script that reads a controllable source and also writes to a dangerous sink: the two
/// conditions for DOM-based cross-site scripting, worth a manual look at how the value flows.
/// Both have to be in the same script, so a page that loads an unrelated library using one of
/// them does not count.
pub fn dom_xss_sink(ctx: &PassiveCtx) -> Vec<Finding> {
    let pair = scripts(ctx).into_iter().find_map(|js| {
        let source = SOURCES.iter().find(|s| js.contains(**s))?;
        let sink = SINKS.iter().find(|s| js.contains(**s))?;
        Some((*source, *sink))
    });
    if let Some((source, sink)) = pair {
        return vec![Finding::new(
            DOM_XSS_SINK,
            Confidence::Tentative,
            ctx.host,
            ctx.path,
            &format!(
                "A script on the page reads input from {source} and also writes to {} in the same script. \
                 Check that the value is encoded or sanitised before it reaches the sink, to rule out \
                 DOM-based cross-site scripting.",
                sink.trim_start_matches('.').trim_end_matches('(')
            ),
        )];
    }
    Vec::new()
}

/// A message-event handler with no visible origin check, so any site that can open the page may
/// post to it and be trusted. Only the sender's origin counts as a check: the page's own
/// `location.origin` says nothing about who sent a message.
pub fn postmessage_origin(ctx: &PassiveCtx) -> Vec<Finding> {
    for js in scripts(ctx) {
        let listens = js.contains("addeventlistener(\"message\"") || js.contains("addeventlistener('message'") || js.contains(".onmessage");
        if !listens {
            continue;
        }
        let checks_sender = js.match_indices(".origin").any(|(at, _)| {
            let before = &js[..at];
            !before.ends_with("location") && !before.ends_with("window") && !before.ends_with("self") && !before.ends_with("document")
        });
        if !checks_sender {
            return vec![Finding::new(
                POSTMESSAGE_NO_ORIGIN,
                Confidence::Tentative,
                ctx.host,
                ctx.path,
                "The page handles cross-document messages but does not appear to check the sender's origin. \
                 A handler that trusts any sender can be driven by another site; compare event.origin against \
                 an allow-list before acting on a message.",
            )];
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_and_sink_in_different_scripts_do_not_count() {
        let apart = "<script>var h = location.hash;</script><script>el.innerHTML = 'x';</script>";
        assert!(dom_xss_sink(&PassiveCtx::new("a.test", "/", true, "", apart)).is_empty());
        let together = "<script>el.innerHTML = location.hash;</script>";
        assert_eq!(dom_xss_sink(&PassiveCtx::new("a.test", "/", true, "", together)).len(), 1);
    }

    #[test]
    fn the_pages_own_origin_is_not_an_origin_check() {
        let js = "<script>window.addEventListener('message', e => { go(location.origin + e.data); });</script>";
        assert_eq!(postmessage_origin(&PassiveCtx::new("a.test", "/", true, "", js)).len(), 1);
        let checked = "<script>window.addEventListener('message', e => { if (e.origin !== 'https://a.test') return; });</script>";
        assert!(postmessage_origin(&PassiveCtx::new("a.test", "/", true, "", checked)).is_empty());
    }
}
