//! The target site map: a hierarchical tree of everything seen in HTTP history, grouped by
//! origin (scheme://host:port) and then by path segment. Each recorded request is filed under
//! the node for its endpoint; a branch gathers every request beneath it on demand.
//!
//! Scope (which URLs count as the target) lives in [`crate::scope`]; this module is only the
//! tree. Nodes are built lazily from history on the UI thread, so the map never duplicates the
//! request bodies — it holds only history ids that point back into the shared history.

use std::collections::BTreeMap;

/// Maximum distinct origin roots retained in a [`SiteMap`].
pub const MAX_SITEMAP_ORIGINS: usize = 2_000;
/// Maximum total nodes (origins + path segments) retained across a [`SiteMap`].
pub const MAX_SITEMAP_NODES: usize = 50_000;
/// Maximum history ids retained per individual [`SiteMapNode`].
pub const MAX_NODE_HISTORY_IDS: usize = 1_000;
/// Maximum distinct query parameter names retained per [`SiteMapNode`].
pub const MAX_NODE_PARAMS: usize = 256;
/// Maximum path segment depth indexed under an origin.
pub const MAX_PATH_DEPTH: usize = 32;

/// One node in the site map: an origin (the root) or a single path segment under it.
/// `history_ids` are the requests whose endpoint is exactly this node; descendants carry the
/// rest. `children` is a `BTreeMap`, so the tree is always in a stable, sorted order.
#[derive(Clone, Debug, Default)]
pub struct SiteMapNode {
    /// The label shown in the tree: the origin for a root, otherwise the path segment.
    pub name: String,
    /// The cumulative URL of this node, used as its stable selection key.
    pub full_url: String,
    /// History ids whose endpoint is exactly this node (not its descendants).
    pub history_ids: Vec<usize>,
    /// The most recent status line filed on this node ("200 OK", "404 Not Found", ...).
    pub latest_status: Option<String>,
    /// The distinct methods seen on this node, in first-seen order.
    pub methods: Vec<String>,
    /// Distinct query parameter names observed on URLs filed directly on this node (C8).
    pub params: Vec<String>,
    pub children: BTreeMap<String, SiteMapNode>,
}

impl SiteMapNode {
    fn new(name: impl Into<String>, full_url: impl Into<String>) -> Self {
        SiteMapNode { name: name.into(), full_url: full_url.into(), ..Default::default() }
    }

    /// File a request on this exact node: remember the history id (once), the method (once),
    /// any query parameter names, and the latest status.
    fn record(&mut self, history_id: usize, method: &str, status: Option<&str>, query_params: &[String]) {
        // ids arrive in increasing order, so a repeat can only be the last one recorded; looking
        // through the whole list would make a busy endpoint quadratic. An id older than the last
        // (a rebuild out of order) is checked against the whole list as before.
        let fresh = match self.history_ids.last() {
            Some(&last) if history_id > last => true,
            Some(_) => !self.history_ids.contains(&history_id),
            None => true,
        };
        if fresh {
            if self.history_ids.len() >= MAX_NODE_HISTORY_IDS {
                self.history_ids.remove(0);
            }
            self.history_ids.push(history_id);
        }
        if !method.is_empty() && !self.methods.iter().any(|m| m == method) {
            self.methods.push(method.to_string());
        }
        for p in query_params {
            if self.params.len() >= MAX_NODE_PARAMS {
                break;
            }
            if !p.is_empty() && !self.params.iter().any(|x| x == p) {
                self.params.push(p.clone());
            }
        }
        if let Some(s) = status.filter(|s| !s.is_empty()) {
            self.latest_status = Some(s.to_string());
        }
    }

    /// Prune history ids strictly less than `min_id` from this subtree, removing child nodes
    /// that become empty leaves. Returns how many child nodes were removed.
    fn prune_before(&mut self, min_id: usize) -> usize {
        self.history_ids.retain(|&id| id >= min_id);
        let mut removed = 0;
        let mut empty_keys = Vec::new();
        for (k, child) in self.children.iter_mut() {
            removed += child.prune_before(min_id);
            if child.history_ids.is_empty() && child.children.is_empty() {
                empty_keys.push(k.clone());
            }
        }
        for k in empty_keys {
            if self.children.remove(&k).is_some() {
                removed += 1;
            }
        }
        removed
    }

    /// All history ids on this node and every descendant, sorted and de-duplicated.
    fn collect(&self, out: &mut Vec<usize>) {
        out.extend_from_slice(&self.history_ids);
        for child in self.children.values() {
            child.collect(out);
        }
    }
}

/// Zero-allocation case-insensitive substring check for ASCII strings, falling back to
/// Unicode lowercasing only when non-ASCII characters are present.
fn contains_ignore_case(haystack: &str, needle_trimmed: &str) -> bool {
    if needle_trimmed.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_trimmed.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_trimmed.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    haystack.to_lowercase().contains(&needle_trimmed.to_lowercase())
}

/// What the site map's filter bar is asking for: the scope toggle and the search text.
/// Borrowed rather than owned, so filtering a frame copies nothing.
#[derive(Clone, Copy, Debug)]
pub struct SiteMapFilter<'a> {
    pub scope: &'a crate::scope::TargetScope,
    /// Show only what the target scope covers.
    pub scope_only: bool,
    /// Plain text, matched against a node's name and its URL, ignoring case.
    pub query: &'a str,
}

impl SiteMapFilter<'_> {
    /// Nothing filtered out: every node is shown.
    pub fn is_open(&self) -> bool {
        !self.scope_only && self.query.trim().is_empty()
    }

    /// The same filter with the search text dropped. Once a node matches the text, everything
    /// under it is shown, so a search for a host does not then hide that host's paths.
    pub fn below_a_match(&self) -> Self {
        SiteMapFilter { query: "", ..*self }
    }

    /// Does the node itself read as a match for the search text? A node with no text to
    /// search for matches everything.
    pub fn hits(&self, node: &SiteMapNode) -> bool {
        let q = self.query.trim();
        q.is_empty() || contains_ignore_case(&node.name, q) || contains_ignore_case(&node.full_url, q)
    }

    /// Is this node an endpoint of its own (a request was filed on it) that the scope covers?
    /// A branch nobody requested directly is not an endpoint, so it stands or falls by what
    /// is underneath it.
    fn endpoint_in_scope(&self, node: &SiteMapNode) -> bool {
        !node.history_ids.is_empty() && self.scope.is_in_scope(&node.full_url)
    }

    /// Is this node drawn? It is if it stands on its own -- an endpoint the filter admits --
    /// or if anything under it does, which is what keeps the folders above a match on screen.
    /// A host whose every endpoint is out of scope therefore disappears entirely rather than
    /// being dimmed, and so does a subtree the scope excludes.
    pub fn keeps(&self, node: &SiteMapNode) -> bool {
        if self.is_open() {
            return true;
        }
        let stands_alone = (!self.scope_only || self.endpoint_in_scope(node)) && self.hits(node);
        // `any` stops at the first child that stays, so a wide tree is not walked in full
        stands_alone || node.children.values().any(|child| self.keeps(child))
    }

    /// Does a request recorded at `url` survive the filter? This is the same question for the
    /// table beside the tree, which lists requests rather than nodes.
    pub fn keeps_url(&self, url: &str) -> bool {
        if self.scope_only && !self.scope.is_in_scope(url) {
            return false;
        }
        contains_ignore_case(url, self.query.trim())
    }
}

/// The whole site map: origins at the top, each a tree of path segments.
#[derive(Clone, Debug, Default)]
pub struct SiteMap {
    /// Keyed by origin ("https://example.com:443"); `BTreeMap` keeps hosts sorted.
    pub roots: BTreeMap<String, SiteMapNode>,
    /// Total nodes across all origins and path segments (bounded by [`MAX_SITEMAP_NODES`]).
    node_count: usize,
    /// Lowest history id already pruned up to, avoiding redundant tree walks.
    pruned_before: usize,
}

/// Split a URL into its normalized origin ("scheme://authority") and its path (no query or fragment),
/// sharing the exact normalization rules of [`crate::scope`].
fn split_origin_path(url: &str) -> (String, String) {
    crate::scope::normalize_url_origin_and_path(url)
}

/// The normalized origin ("scheme://authority") that [`SiteMap::insert_url`] groups `url` under.
pub fn origin_for(url: &str) -> String {
    split_origin_path(url).0
}

/// The `SiteMapNode::full_url` key that [`SiteMap::insert_url`] files `url` under.
pub fn node_url_for(url: &str) -> String {
    let (mut full, path) = split_origin_path(url);
    for seg in path.split('/').filter(|s| !s.is_empty()).take(MAX_PATH_DEPTH) {
        full.push('/');
        full.push_str(seg);
    }
    full
}

impl SiteMap {
    /// Total number of nodes (origins + path segments) currently held in the map.
    pub fn node_count(&self) -> usize {
        self.node_count
    }

    /// File a recorded request: build (or walk to) the origin root and then one node per path
    /// segment (bounded by [`MAX_SITEMAP_ORIGINS`], [`MAX_SITEMAP_NODES`], and [`MAX_PATH_DEPTH`]),
    /// and record the request on the deepest node.
    pub fn insert_url(&mut self, url: &str, history_id: usize, method: &str, status: Option<&str>) {
        let (origin, path) = split_origin_path(url);
        let qparams = extract_query_params(url);
        if !self.roots.contains_key(&origin) {
            if self.roots.len() >= MAX_SITEMAP_ORIGINS || self.node_count >= MAX_SITEMAP_NODES {
                return;
            }
            self.roots
                .insert(origin.clone(), SiteMapNode::new(origin.clone(), origin.clone()));
            self.node_count += 1;
        }
        let Some(mut node) = self.roots.get_mut(&origin) else {
            return;
        };
        for seg in path.split('/').filter(|s| !s.is_empty()).take(MAX_PATH_DEPTH) {
            let exists = node.children.contains_key(seg);
            if !exists && self.node_count >= MAX_SITEMAP_NODES {
                break;
            }
            let full = format!("{}/{}", node.full_url, seg);
            node = node.children.entry(seg.to_string()).or_insert_with(|| {
                self.node_count += 1;
                SiteMapNode::new(seg, full)
            });
        }
        node.record(history_id, method, status, &qparams);
    }

    /// Remove any history ids strictly less than `min_id` (evicted from the ring buffer) and
    /// prune empty leaf nodes. No-op if `min_id <= self.pruned_before`.
    pub fn prune_before(&mut self, min_id: usize) {
        if min_id <= self.pruned_before {
            return;
        }
        self.pruned_before = min_id;
        let mut removed = 0;
        let mut empty_roots = Vec::new();
        for (origin, root) in self.roots.iter_mut() {
            removed += root.prune_before(min_id);
            if root.history_ids.is_empty() && root.children.is_empty() {
                empty_roots.push(origin.clone());
            }
        }
        for origin in empty_roots {
            if self.roots.remove(&origin).is_some() {
                removed += 1;
            }
        }
        self.node_count = self.node_count.saturating_sub(removed);
    }

    /// Whether a node for `url` already exists in the site map.
    pub fn contains_url(&self, url: &str) -> bool {
        self.node_at(url).is_some()
    }

    /// Look up the node for `url` in `O(depth)` by walking origin and path segments directly.
    fn node_at(&self, url: &str) -> Option<&SiteMapNode> {
        let (origin, path) = split_origin_path(url);
        let mut node = self.roots.get(&origin)?;
        for seg in path.split('/').filter(|s| !s.is_empty()).take(MAX_PATH_DEPTH) {
            node = node.children.get(seg)?;
        }
        Some(node)
    }

    /// Every history id filed under the node whose `full_url` is `path` (the node itself and
    /// all of its descendants), sorted and de-duplicated. Empty if no such node exists.
    pub fn collect_history_ids(&self, path: &str) -> Vec<usize> {
        let mut out = Vec::new();
        if let Some(node) = self.node_at(path) {
            node.collect(&mut out);
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Extract distinct query parameter names from a URL (e.g. `https://a.test/x?id=1&sort=asc`).
pub fn extract_query_params(url: &str) -> Vec<String> {
    let Some((_, rest)) = url.split_once('?') else { return Vec::new() };
    let query = rest.split('#').next().unwrap_or(rest);
    let mut out = Vec::new();
    for pair in query.split('&') {
        let name = pair.split('=').next().unwrap_or("").trim();
        if !name.is_empty() && !out.iter().any(|x| x == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// Extract parameter names and their source (`query`, `form`, `json`, `cookie`) from a raw HTTP request.
pub fn extract_request_params(url: &str, raw_request: &str) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let mut push = |name: String, kind: &'static str| {
        if !name.is_empty() && !out.iter().any(|(n, k)| n == &name && *k == kind) {
            out.push((name, kind));
        }
    };
    for p in extract_query_params(url) {
        push(p, "query");
    }
    let (_, _, headers, body) = crate::http::parse_raw_request(raw_request);
    let mut content_type = String::new();
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                if let Some((name, _)) = part.split_once('=') {
                    push(name.trim().to_string(), "cookie");
                }
            }
        } else if k.eq_ignore_ascii_case("content-type") {
            content_type = v.to_ascii_lowercase();
        }
    }
    let body_trimmed = body.trim();
    if !body_trimmed.is_empty() {
        if content_type.contains("json") || body_trimmed.starts_with('{') {
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body_trimmed) {
                for k in map.keys() {
                    push(k.clone(), "json");
                }
            }
        } else if content_type.contains("x-www-form-urlencoded") || (!body_trimmed.starts_with('<') && body_trimmed.contains('=')) {
            for pair in body_trimmed.split('&') {
                if let Some((k, _)) = pair.split_once('=') {
                    let k = k.trim();
                    if !k.is_empty() && k.len() <= 64 && !k.contains(char::is_whitespace) {
                        push(k.to_string(), "form");
                    }
                }
            }
        }
    }
    out
}

/// Extract external `<script src="...">` URLs from an HTML response body.
pub fn extract_script_srcs(base_url: &str, html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let low = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = low[pos..].find("<script") {
        let start = pos + rel;
        let Some(end_rel) = html[start..].find('>') else { break };
        let tag = &html[start..start + end_rel + 1];
        if let Some(src) = attr_value(tag, "src") {
            let resolved = resolve_script_url(base_url, &src);
            if !resolved.is_empty() && !out.contains(&resolved) {
                out.push(resolved);
            }
        }
        pos = start + end_rel + 1;
    }
    out
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    let low = tag.to_ascii_lowercase();
    let bytes = low.as_bytes();
    let mut i = 0;
    while let Some(rel) = low[i..].find(name) {
        let at = i + rel;
        let before_ok = at == 0 || bytes[at - 1].is_ascii_whitespace();
        let after = at + name.len();
        if before_ok && after < bytes.len() {
            let rest = tag[after..].trim_start();
            if let Some(val_part) = rest.strip_prefix('=') {
                let val_part = val_part.trim_start();
                let val = if let Some(q) = val_part.strip_prefix('"') {
                    q.split('"').next().unwrap_or("")
                } else if let Some(q) = val_part.strip_prefix('\'') {
                    q.split('\'').next().unwrap_or("")
                } else {
                    val_part.split(|c: char| c.is_ascii_whitespace() || c == '>').next().unwrap_or("")
                };
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
        i = after;
    }
    None
}

fn resolve_script_url(base: &str, src: &str) -> String {
    let s = src.trim();
    if s.starts_with("http://") || s.starts_with("https://") {
        return s.to_string();
    }
    let (origin, base_path) = split_origin_path(base);
    if s.starts_with("//") {
        let scheme = origin.split("://").next().unwrap_or("https");
        return format!("{scheme}:{s}");
    }
    if s.starts_with('/') {
        return format!("{origin}{s}");
    }
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    format!("{origin}{dir}{s}")
}

/// True when `finding` belongs to `branch_url` (same host and segment-aligned path prefix).
pub fn finding_under_branch(finding: &crate::findings::Finding, branch_url: &str) -> bool {
    let (origin, bpath) = split_origin_path(branch_url);
    if let Some((bscheme, _)) = origin.split_once("://") {
        let fscheme = finding.scheme.trim();
        if !fscheme.is_empty() && !fscheme.eq_ignore_ascii_case(bscheme) {
            return false;
        }
    }
    let bhost = origin.split("://").nth(1).unwrap_or(&origin);
    let fhost = finding.host.trim().to_ascii_lowercase();
    let fhost_norm = fhost
        .strip_suffix(":80")
        .or_else(|| fhost.strip_suffix(":443"))
        .unwrap_or(&fhost);
    if fhost != bhost && fhost_norm != bhost {
        return false;
    }
    let bclean = bpath.trim_end_matches('/');
    if bclean.is_empty() {
        return true;
    }
    let fpath = finding.path.split(['?', '#']).next().unwrap_or(&finding.path);
    fpath == bclean || fpath.starts_with(&format!("{bclean}/"))
}

/// Count findings and return highest severity under `branch_url` for tree badges (C8).
pub fn node_issue_summary(branch_url: &str, findings: &[&crate::findings::Finding]) -> Option<(usize, crate::findings::Severity)> {
    let mut count = 0usize;
    let mut max_sev: Option<crate::findings::Severity> = None;
    for f in findings {
        if f.is_false_positive() {
            continue;
        }
        if finding_under_branch(f, branch_url) {
            count += 1;
            max_sev = Some(match max_sev {
                None => f.severity,
                Some(cur) if f.severity > cur => f.severity,
                Some(cur) => cur,
            });
        }
    }
    max_sev.map(|s| (count, s))
}

/// Enriched per-branch intelligence aggregated lazily for the selected Site Map node (C8).
#[derive(Clone, Debug, Default)]
pub struct BranchInsights {
    /// Distinct `(parameter_name, source)` pairs discovered across requests in this branch.
    pub parameters: Vec<(String, &'static str)>,
    /// All scanner / imported findings matching this branch.
    pub issues: Vec<crate::findings::Finding>,
    /// Annotated rows `(history_id, url, note_summary)` under this branch.
    pub comments: Vec<(usize, String, String)>,
    /// Script URLs (`.js` resources and `<script src>` references) under this branch.
    pub scripts: Vec<String>,
    /// JS-referenced endpoints extracted from HTML/JS responses in this branch.
    pub js_endpoints: Vec<String>,
}

/// Collect enriched insights for `branch_url` from the store and findings (bounded to at most
/// 200 recent entries so large branches stay fast and memory-safe).
pub fn collect_branch_insights(
    branch_url: &str,
    history_ids: &[usize],
    store: &crate::store::Store,
    all_findings: &[&crate::findings::Finding],
) -> BranchInsights {
    const MAX_ENTRIES: usize = 200;
    let mut out = BranchInsights::default();

    for f in all_findings {
        if finding_under_branch(f, branch_url) {
            out.issues.push((*f).clone());
        }
    }
    out.issues.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.name.cmp(&b.name)));

    let start = history_ids.len().saturating_sub(MAX_ENTRIES);
    for &id in &history_ids[start..] {
        if let Some(row) = store.row(id) {
            let url = crate::http::entry_url(&row);
            let note = row.note_summary();
            if !note.is_empty() {
                out.comments.push((id, url.clone(), note));
            }
            let path_low = row.path.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
            let mime_low = row.mime.to_ascii_lowercase();
            let is_js = path_low.ends_with(".js") || path_low.ends_with(".mjs") || mime_low.contains("javascript");
            if is_js && !out.scripts.contains(&url) {
                out.scripts.push(url.clone());
            }
            if let Some(entry) = store.load(id) {
                let req_text = entry.request.text();
                for (name, src) in extract_request_params(&url, &req_text) {
                    if !out.parameters.iter().any(|(n, s)| n == &name && *s == src) {
                        out.parameters.push((name, src));
                    }
                }
                let is_html = mime_low.contains("html");
                if is_html || is_js {
                    let resp_text = entry.response.text();
                    let body = resp_text
                        .split_once("\r\n\r\n")
                        .or_else(|| resp_text.split_once("\n\n"))
                        .map_or("", |(_, b)| b);
                    if is_html {
                        for s in extract_script_srcs(&url, body) {
                            if !out.scripts.contains(&s) {
                                out.scripts.push(s);
                            }
                        }
                    }
                    for ep in crate::http::extract_js_endpoints(&url, body) {
                        if !out.js_endpoints.contains(&ep) {
                            out.js_endpoints.push(ep);
                        }
                    }
                }
            }
        }
    }
    out.parameters.sort();
    out.scripts.sort();
    out.js_endpoints.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{assert_table, HttpFixture};

    /// A map of three hosts: one wholly inside the scope, one with an excluded subtree, and
    /// one nobody put in scope at all.
    fn filtered_map() -> SiteMap {
        let mut map = SiteMap::default();
        let mut id = 0;
        let mut put = |map: &mut SiteMap, url: &str| {
            id += 1;
            map.insert_url(url, id, "GET", Some("200 OK"));
        };
        put(&mut map, "https://shop.internal/api/v1/orders");
        put(&mut map, "https://shop.internal/api/v1/accounts");
        put(&mut map, "https://shop.internal/static/app.js");
        put(&mut map, "https://shop.internal/static/logo.png");
        put(&mut map, "https://metrics.external-host.test/collect");
        put(&mut map, "https://metrics.external-host.test/beacon/ping");
        put(&mut map, "https://cdn.internal/assets/style.css");
        map
    }

    /// The hosts and folders drawn under this filter, as "host > folder > ..." lines, in the
    /// order the tree shows them.
    fn drawn(map: &SiteMap, filter: SiteMapFilter<'_>) -> Vec<String> {
        fn walk(node: &SiteMapNode, trail: &str, filter: SiteMapFilter<'_>, out: &mut Vec<String>) {
            if !filter.keeps(node) {
                return;
            }
            let trail = if trail.is_empty() { node.name.clone() } else { format!("{trail} > {}", node.name) };
            out.push(trail.clone());
            // the drawing code reveals everything under a node that matched the search text
            let below = if filter.hits(node) { filter.below_a_match() } else { filter };
            for child in node.children.values() {
                walk(child, &trail, below, out);
            }
        }
        let mut out = Vec::new();
        for root in map.roots.values() {
            walk(root, "", filter, &mut out);
        }
        out
    }

    /// "Scope only" hides a host with nothing in scope under it, and an excluded folder,
    /// outright -- while every folder on the way down to something in scope stays, so the
    /// branch can still be opened. Switching it off brings the whole tree back.
    #[test]
    fn site_map_filtering_matrix() {
        let map = filtered_map();
        let mut scope = crate::scope::TargetScope::default();
        scope.include.push(crate::scope::ScopeRule::new("https://shop.internal"));
        scope.exclude.push(crate::scope::ScopeRule::new("https://shop.internal/static"));
        let scope = &scope;

        let everything = [
            "https://cdn.internal",
            "https://cdn.internal > assets",
            "https://cdn.internal > assets > style.css",
            "https://metrics.external-host.test",
            "https://metrics.external-host.test > beacon",
            "https://metrics.external-host.test > beacon > ping",
            "https://metrics.external-host.test > collect",
            "https://shop.internal",
            "https://shop.internal > api",
            "https://shop.internal > api > v1",
            "https://shop.internal > api > v1 > accounts",
            "https://shop.internal > api > v1 > orders",
            "https://shop.internal > static",
            "https://shop.internal > static > app.js",
            "https://shop.internal > static > logo.png",
        ];
        let in_scope_only = [
            "https://shop.internal",
            "https://shop.internal > api",
            "https://shop.internal > api > v1",
            "https://shop.internal > api > v1 > accounts",
            "https://shop.internal > api > v1 > orders",
        ];

        struct Case<'a> {
            name: &'a str,
            scope_only: bool,
            query: &'a str,
            expected: Vec<&'a str>,
        }
        let cases = [
            Case { name: "no filter shows every host", scope_only: false, query: "", expected: everything.to_vec() },
            Case {
                name: "scope only drops the host with nothing in scope and the excluded folder",
                scope_only: true,
                query: "",
                expected: in_scope_only.to_vec(),
            },
            Case {
                name: "a search keeps the folders above what matched",
                scope_only: false,
                query: "orders",
                expected: vec!["https://shop.internal", "https://shop.internal > api", "https://shop.internal > api > v1", "https://shop.internal > api > v1 > orders"],
            },
            Case {
                name: "matching a host reveals everything under it",
                scope_only: false,
                query: "cdn.internal",
                expected: vec!["https://cdn.internal", "https://cdn.internal > assets", "https://cdn.internal > assets > style.css"],
            },
            Case {
                name: "the search ignores case",
                scope_only: false,
                query: "COLLECT",
                expected: vec!["https://metrics.external-host.test", "https://metrics.external-host.test > collect"],
            },
            Case {
                name: "both at once: the search cannot bring back what the scope hid",
                scope_only: true,
                query: "static",
                expected: vec![],
            },
            Case {
                name: "both at once, on something in scope",
                scope_only: true,
                query: "accounts",
                expected: vec!["https://shop.internal", "https://shop.internal > api", "https://shop.internal > api > v1", "https://shop.internal > api > v1 > accounts"],
            },
            Case { name: "a search nothing matches empties the tree", scope_only: false, query: "nowhere", expected: vec![] },
            // turning the toggle off restores the tree, which is what lets the UI keep the
            // folders open: nothing about the map itself changed
            Case { name: "turning scope only off restores every host", scope_only: false, query: "", expected: everything.to_vec() },
        ];

        assert_table!(cases, |idx, Case { name, scope_only, query, expected }| {
            let filter = SiteMapFilter { scope, scope_only, query };
            assert_eq!(drawn(&map, filter), expected, "case #{idx} ({name})");
        });
    }

    /// The requests listed beside the tree answer the same filter as the tree does.
    #[test]
    fn site_map_filter_on_recorded_requests_matrix() {
        let mut scope = crate::scope::TargetScope::default();
        scope.include.push(crate::scope::ScopeRule::new("https://shop.internal"));
        scope.exclude.push(crate::scope::ScopeRule::new("https://shop.internal/static"));
        let scope = &scope;

        let cases: [(&str, bool, &str, &str, bool); 6] = [
            ("in scope, no search", true, "", "https://shop.internal/api/v1/orders", true),
            ("excluded folder", true, "", "https://shop.internal/static/app.js", false),
            ("another host entirely", true, "", "https://metrics.external-host.test/collect", false),
            ("out of scope, but the filter is off", false, "", "https://metrics.external-host.test/collect", true),
            ("the search reaches the address", false, "orders", "https://shop.internal/api/v1/orders", true),
            ("and turns away what it does not match", false, "orders", "https://shop.internal/api/v1/accounts", false),
        ];
        assert_table!(cases, |idx, (what, scope_only, query, url, expected)| {
            let filter = SiteMapFilter { scope, scope_only, query };
            assert_eq!(filter.keeps_url(url), expected, "case #{idx} ({what})");
        });
    }

    #[test]
    fn site_map_tree_insertion_matrix() {
        // 1. Hierarchical segmentation, query/fragment stripping, deduplication & status tracking
        let mut map = SiteMap::default();
        let entries = [
            HttpFixture::get("example.com", "/api/v1/users?page=1#top")
                .with_tls(true)
                .with_response("200 OK", "[]")
                .into_history_entry(1, "Proxy"),
            HttpFixture::post("example.com", "/api/v1/orders", "{}")
                .with_tls(true)
                .with_response("201 Created", "{}")
                .into_history_entry(2, "Proxy"),
            HttpFixture::get("example.com", "/api/v1/users?id=3")
                .with_method("DELETE")
                .with_tls(true)
                .with_response("204 No Content", "")
                .into_history_entry(3, "Proxy"),
            // Duplicate insertion of history_id=1 and method="GET" must deduplicate
            HttpFixture::get("example.com", "/api/v1/users")
                .with_tls(true)
                .with_response("200 OK", "[]")
                .into_history_entry(1, "Proxy"),
        ];

        for e in &entries {
            map.insert_url(&e.url, e.id, &e.method, Some(&e.status));
        }

        assert_eq!(map.roots.len(), 1);
        let root = &map.roots["https://example.com"];
        assert_eq!(root.name, "https://example.com");

        let v1 = &root.children["api"].children["v1"];
        assert_eq!(v1.children.keys().collect::<Vec<_>>(), vec!["orders", "users"]);

        let users = &v1.children["users"];
        assert_eq!(users.full_url, "https://example.com/api/v1/users");
        assert_eq!(users.history_ids, vec![1, 3]);
        assert_eq!(users.methods, vec!["GET", "DELETE"]);
        assert_eq!(users.latest_status.as_deref(), Some("200 OK"));
        assert!(root.children["api"].history_ids.is_empty());

        // 2. Branch collection, multi-origin isolation & root-path filing matrix
        let mut multi_map = SiteMap::default();
        let insert_rows = [
            ("https://a.test/api/users", 1, "GET", Some("200 OK")),
            ("https://a.test/api/orders", 2, "GET", Some("200 OK")),
            ("https://a.test/login", 3, "POST", Some("302 Found")),
            ("https://a.test/", 4, "GET", Some("200 OK")),
            ("https://a.test", 5, "HEAD", Some("200 OK")),
            ("http://a.test/x", 6, "GET", None),
            ("https://b.test/x", 7, "GET", None),
        ];
        for (url, id, method, status) in insert_rows {
            multi_map.insert_url(url, id, method, status);
        }

        assert_eq!(multi_map.roots.len(), 3, "separate origins (scheme or host) do not merge");
        assert_eq!(multi_map.roots["https://a.test"].history_ids, vec![4, 5]);
        assert_eq!(multi_map.roots["https://a.test"].methods, vec!["GET", "HEAD"]);

        let collect_cases = [
            ("/api branch gathers both leaves under it", "https://a.test/api", vec![1, 2]),
            ("/login leaf gathers only its own id", "https://a.test/login", vec![3]),
            ("origin root gathers root ids and all descendant leaves", "https://a.test", vec![1, 2, 3, 4, 5]),
            ("plain HTTP origin stays isolated from HTTPS origin", "http://a.test/x", vec![6]),
            ("second host origin stays isolated", "https://b.test/x", vec![7]),
            ("unknown node gathers empty vector", "https://a.test/missing", vec![]),
        ];

        assert_table!(collect_cases, |(name, query_url, expected_ids)| {
            assert_eq!(multi_map.collect_history_ids(query_url), expected_ids, "{name}");
        });
    }

    #[test]
    fn site_map_issue_association_matrix() {
        let mut map = SiteMap::default();
        let e1 = HttpFixture::get("shop.test", "/account/login")
            .with_tls(false)
            .with_response("200 OK", "<input type=\"password\">")
            .into_history_entry(1, "Proxy");
        let e2 = HttpFixture::get("shop.test", "/account/profile")
            .with_tls(true)
            .with_response("200 OK", "Contact admin@shop.test at 10.0.0.42")
            .into_history_entry(2, "Proxy");

        map.insert_url(&e1.url, e1.id, &e1.method, Some(&e1.status));
        map.insert_url(&e2.url, e2.id, &e2.method, Some(&e2.status));

        let findings = vec![
            crate::findings::Finding::new(
                crate::findings::CLEARTEXT_PASSWORD,
                crate::findings::Confidence::Certain,
                &e1.host,
                &e1.path,
                "cleartext password form",
            ),
            crate::findings::Finding::new(
                crate::findings::PASSWORD_AUTOCOMPLETE,
                crate::findings::Confidence::Firm,
                &e1.host,
                &e1.path,
                "autocomplete enabled",
            ),
            crate::findings::Finding::new(
                crate::findings::EMAIL_DISCLOSED,
                crate::findings::Confidence::Certain,
                &e2.host,
                &e2.path,
                "admin@shop.test",
            ),
            crate::findings::Finding::new(
                crate::findings::PRIVATE_IP_DISCLOSED,
                crate::findings::Confidence::Certain,
                &e2.host,
                &e2.path,
                "10.0.0.42",
            ),
        ];
        let findings = crate::findings::consolidate(findings);

        let assoc_cases = [
            ("http://shop.test/account/login", "Cleartext submission of password", true),
            ("http://shop.test/account/login", "Password field with autocomplete enabled", true),
            ("https://shop.test/account/profile", "Email addresses disclosed", true),
            ("https://shop.test/account/profile", "Private IP addresses disclosed", true),
            ("https://shop.test/account/profile", "Cleartext submission of password", false),
        ];

        assert_table!(assoc_cases, |(node_url, expected_issue, should_exist)| {
            let ids = map.collect_history_ids(node_url);
            assert!(!ids.is_empty(), "node {node_url} exists in site map");
            let (_, node_path) = split_origin_path(node_url);
            let matched = findings.iter().any(|f| f.path == node_path && f.name == expected_issue);
            assert_eq!(matched, should_exist, "node '{node_url}' issue '{expected_issue}'");
        });
    }

    #[test]
    fn branch_insights_extracts_params_issues_comments_scripts_and_js_endpoints() {
        let store = crate::store::Store::temporary();
        let mut e1 = HttpFixture::post("shop.test", "/api/v1/orders?page=2&sort=desc", r#"{"itemId":42,"qty":1}"#)
            .with_tls(true)
            .with_header("Content-Type", "application/json")
            .with_header("Cookie", "sid=abc; theme=dark")
            .with_response("200 OK", "<html><head><script src=\"/assets/app.js\"></script></head><script>fetch('/api/v1/checkout')</script></html>")
            .into_history_entry(1, "Proxy");
        e1.row.mime = "text/html".into();
        e1.row.comment = "Check authz on itemId".into();
        store.push(e1);

        let mut e2 = HttpFixture::get("shop.test", "/api/v1/app.js")
            .with_tls(true)
            .with_response("200 OK", "const u = '/api/v1/profile';")
            .into_history_entry(2, "Proxy");
        e2.row.mime = "application/javascript".into();
        store.push(e2);

        let mut f_in = crate::findings::Finding::new(
            crate::findings::REFLECTED_XSS,
            crate::findings::Confidence::Firm,
            "shop.test",
            "/api/v1/orders?page=2",
            "test",
        );
        f_in.severity = crate::findings::Severity::High;
        let f_out = crate::findings::Finding::new(
            crate::findings::REFLECTED_XSS,
            crate::findings::Confidence::Firm,
            "shop.test",
            "/other/page",
            "test",
        );
        let findings = [&f_in, &f_out];

        assert_eq!(node_issue_summary("https://shop.test/api/v1", &findings), Some((1, crate::findings::Severity::High)));
        assert_eq!(node_issue_summary("https://shop.test/other", &findings), Some((1, crate::findings::Severity::High)));

        let ins = collect_branch_insights("https://shop.test/api/v1", &[1, 2], &store, &findings);
        assert!(ins.parameters.contains(&("page".into(), "query")));
        assert!(ins.parameters.contains(&("itemId".into(), "json")));
        assert!(ins.parameters.contains(&("sid".into(), "cookie")));
        assert_eq!(ins.issues.len(), 1);
        assert_eq!(ins.comments.len(), 1);
        assert!(ins.comments[0].2.contains("Check authz"));
        assert!(ins.scripts.iter().any(|s| s.ends_with("/assets/app.js")));
        assert!(ins.scripts.iter().any(|s| s.ends_with("/api/v1/app.js")));
        assert!(ins.js_endpoints.iter().any(|u| u.ends_with("/api/v1/checkout")));
        assert!(ins.js_endpoints.iter().any(|u| u.ends_with("/api/v1/profile")));
    }

    #[test]
    fn branch_matching_respects_scheme_and_excludes_false_positives_from_summary() {
        let mut http_only = crate::findings::Finding::new(
            crate::findings::CLEARTEXT_PASSWORD,
            crate::findings::Confidence::Certain,
            "shop.test",
            "/login",
            "http cleartext",
        );
        http_only.scheme = "http".into();

        let mut fp_by_sev = crate::findings::Finding::new(
            crate::findings::SQL_INJECTION,
            crate::findings::Confidence::Firm,
            "shop.test",
            "/login",
            "fp1",
        );
        fp_by_sev.scheme = "https".into();
        fp_by_sev.set_false_positive(true);

        let mut fp_by_status = crate::findings::Finding::new(
            crate::findings::REFLECTED_XSS,
            crate::findings::Confidence::Firm,
            "shop.test",
            "/login",
            "fp2",
        );
        fp_by_status.scheme = "https".into();
        fp_by_status.status = crate::findings::FindingStatus::FalsePositive;

        let refs = [&http_only, &fp_by_sev, &fp_by_status];
        assert!(finding_under_branch(&http_only, "http://shop.test/login"));
        assert!(!finding_under_branch(&http_only, "https://shop.test/login"));
        assert_eq!(
            node_issue_summary("http://shop.test/login", &refs),
            Some((1, crate::findings::Severity::High))
        );
        assert_eq!(node_issue_summary("https://shop.test/login", &refs), None);
    }

    #[test]
    fn sitemap_url_normalization_matches_scope_rules() {
        let mut scope = crate::scope::TargetScope::default();
        scope.include.push(crate::scope::ScopeRule::new("https://shop.test/admin"));

        let variants = [
            "https://Shop.TEST.:443/x/../%61dmin/panel?a=1#frag",
            "https://shop.test/./admin\\panel",
            "https://shop.test/admin%2fpanel",
            "https://user:pass@shop.test:443//admin/panel",
        ];

        let mut map = SiteMap::default();
        for (i, url) in variants.iter().enumerate() {
            assert!(scope.is_in_scope(url), "scope admits {url}");
            map.insert_url(url, i + 1, "GET", Some("200 OK"));
        }

        // All equivalent variants collapse onto a single origin and a single normalized node.
        assert_eq!(map.roots.len(), 1);
        assert_eq!(origin_for(variants[0]), "https://shop.test");
        assert_eq!(node_url_for(variants[0]), "https://shop.test/admin/panel");
        let ids = map.collect_history_ids("https://shop.test/admin/panel");
        assert_eq!(ids, vec![1, 2, 3, 4]);

        // IPv6 default port stripping and non-default port preservation.
        assert_eq!(origin_for("http://[::1]:80/api"), "http://[::1]");
        assert_eq!(origin_for("http://[::1]:8080/api"), "http://[::1]:8080");
    }

    #[test]
    fn sitemap_enforces_bounds_and_prunes_evicted_history_ids() {
        let mut map = SiteMap::default();

        // Deep path is capped at MAX_PATH_DEPTH segments.
        let deep_path = (0..(MAX_PATH_DEPTH + 10)).map(|i| format!("s{i}")).collect::<Vec<_>>().join("/");
        let deep_url = format!("https://deep.test/{deep_path}");
        map.insert_url(&deep_url, 1, "GET", Some("200 OK"));
        assert_eq!(map.node_count(), 1 + MAX_PATH_DEPTH, "origin + MAX_PATH_DEPTH segments");

        // Per-node history_ids are capped at MAX_NODE_HISTORY_IDS (retaining newest).
        for id in 2..=(MAX_NODE_HISTORY_IDS + 25) {
            map.insert_url("https://busy.test/api", id, "GET", Some("200 OK"));
        }
        let api_ids = map.collect_history_ids("https://busy.test/api");
        assert_eq!(api_ids.len(), MAX_NODE_HISTORY_IDS);
        assert_eq!(api_ids.first().copied(), Some(26));
        assert_eq!(api_ids.last().copied(), Some(MAX_NODE_HISTORY_IDS + 25));

        // Per-node params are capped at MAX_NODE_PARAMS.
        let many_params = (0..(MAX_NODE_PARAMS + 20)).map(|i| format!("p{i}=1")).collect::<Vec<_>>().join("&");
        map.insert_url(&format!("https://params.test/q?{many_params}"), 9999, "GET", Some("200 OK"));
        let params_node = map.node_at("https://params.test/q").unwrap();
        assert_eq!(params_node.params.len(), MAX_NODE_PARAMS);

        // Pruning evicted ids removes dead ids and empty leaf/origin nodes, updating node_count.
        let before_nodes = map.node_count();
        map.prune_before(100);
        assert!(!map.contains_url(&deep_url), "evicted deep.test origin pruned completely");
        assert!(map.node_count() < before_nodes);
        let remaining_api = map.collect_history_ids("https://busy.test/api");
        assert!(remaining_api.iter().all(|&id| id >= 100));
    }
}
