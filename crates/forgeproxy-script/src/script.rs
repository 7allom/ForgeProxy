//! Embedded sandboxed scripting engine built on Rhai.
//!
//! Scripts run strictly in-memory with hard resource caps (operation count, call depth,
//! expression depth, string/array/map sizes) and no filesystem, environment, or process
//! access. Every privileged capability is gated behind explicit least-privilege
//! [`ScriptPermissions`] flags on each [`UserScript`].

use crate::http::{EntryRow, HttpEntry};
use crate::findings::{Confidence, Finding, Severity, NO_CWE};
use md5::Md5;
use rhai::{Dynamic, Engine, Map, Scope, AST};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Hard execution limits applied to every sandboxed Rhai engine instance.
pub const MAX_OPERATIONS: u64 = 50_000;
pub const MAX_EXPR_DEPTH: usize = 64;
pub const MAX_FUNCTION_EXPR_DEPTH: usize = 32;
pub const MAX_CALL_LEVELS: usize = 16;
pub const MAX_STRING_SIZE: usize = 256 * 1024;
pub const MAX_ARRAY_SIZE: usize = 4_096;
pub const MAX_MAP_SIZE: usize = 512;
/// Maximum outbound requests one active-check script may issue per target invocation.
pub const MAX_ACTIVE_REQUESTS: usize = 16;
/// Maximum findings a single script invocation may emit before dropping additional reports.
const MAX_SCRIPT_FINDINGS: usize = 32;
/// Maximum log lines retained per script invocation.
const MAX_LOG_LINES: usize = 64;
/// Maximum compiled ASTs cached in RAM.
const AST_CACHE_CAP: usize = 256;

/// Where a script plugs into ForgeProxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ScriptKind {
    /// Inspects or modifies live proxy HTTP requests (`on_request`) and responses (`on_response`).
    #[default]
    TrafficHook,
    /// Evaluates captured or crawled HTTP responses (`check_passive`) and reports findings.
    PassiveCheck,
    /// Runs scoped probes against scan targets (`check_active`) and reports findings.
    ActiveCheck,
    /// Filters rows in HTTP History and Logger (`matches`).
    TrafficFilter,
    /// Generates indexed test vectors lazily for Intruder (`item_at` or `generate`).
    InputGenerator,
}

impl ScriptKind {
    pub const ALL: [ScriptKind; 5] = [
        ScriptKind::TrafficHook,
        ScriptKind::PassiveCheck,
        ScriptKind::ActiveCheck,
        ScriptKind::TrafficFilter,
        ScriptKind::InputGenerator,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ScriptKind::TrafficHook => "Traffic hook",
            ScriptKind::PassiveCheck => "Passive check",
            ScriptKind::ActiveCheck => "Active check",
            ScriptKind::TrafficFilter => "Traffic filter",
            ScriptKind::InputGenerator => "Input generator",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            ScriptKind::TrafficHook => "HOOK",
            ScriptKind::PassiveCheck => "PASSIVE",
            ScriptKind::ActiveCheck => "ACTIVE",
            ScriptKind::TrafficFilter => "FILTER",
            ScriptKind::InputGenerator => "INPUT",
        }
    }

    pub fn entry_hint(self) -> &'static str {
        match self {
            ScriptKind::TrafficHook => "fn on_request(req) / fn on_response(resp)",
            ScriptKind::PassiveCheck => "fn check_passive(exchange)",
            ScriptKind::ActiveCheck => "fn check_active(target)",
            ScriptKind::TrafficFilter => "fn matches(row)",
            ScriptKind::InputGenerator => "fn item_at(index) / fn generate(count)",
        }
    }

    /// Short single-line summary of where scripts of this kind take effect.
    pub fn runs_in_hint(self) -> &'static str {
        match self {
            ScriptKind::TrafficHook => "Hooks live proxy requests and responses.",
            ScriptKind::PassiveCheck => "Runs during Dashboard passive audits on captured and crawled traffic.",
            ScriptKind::ActiveCheck => "Runs during Dashboard active scans against in-scope targets.",
            ScriptKind::TrafficFilter => "Appears in the HTTP History and Logger filter bar.",
            ScriptKind::InputGenerator => "Selectable as a payload source in Intruder.",
        }
    }

    /// Compact entry-point signature and input fields contract for the editor footer.
    pub fn contract_hint(self) -> &'static str {
        match self {
            ScriptKind::TrafficHook => {
                "fn on_request(req) / fn on_response(resp) — fields: url, method, path, status, headers, body"
            }
            ScriptKind::PassiveCheck => {
                "fn check_passive(exchange) — fields: host, path, url, secure, headers, body; report(...)"
            }
            ScriptKind::ActiveCheck => {
                "fn check_active(target) — fields: url, host, path; send_request(...), report(...)"
            }
            ScriptKind::TrafficFilter => {
                "fn matches(row) -> bool — fields: id, tool, method, host, path, url, status, status_code, length, mime, protocol"
            }
            ScriptKind::InputGenerator => {
                "fn item_at(index) -> string  or  fn generate(count) -> array"
            }
        }
    }

    /// Stable lowercase identifier used in `// @kind <key>` `.rhai` metadata headers.
    pub fn as_meta_key(self) -> &'static str {
        match self {
            ScriptKind::TrafficHook => "traffic_hook",
            ScriptKind::PassiveCheck => "passive_check",
            ScriptKind::ActiveCheck => "active_check",
            ScriptKind::TrafficFilter => "traffic_filter",
            ScriptKind::InputGenerator => "input_generator",
        }
    }

    /// Parse a `// @kind <key>` metadata value (case-insensitive, tolerates spaces/hyphens).
    pub fn from_meta_key(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | ' '))
            .flat_map(|c| c.to_lowercase())
            .collect();
        match normalized.as_str() {
            "traffichook" => Some(ScriptKind::TrafficHook),
            "passivecheck" => Some(ScriptKind::PassiveCheck),
            "activecheck" => Some(ScriptKind::ActiveCheck),
            "trafficfilter" => Some(ScriptKind::TrafficFilter),
            "inputgenerator" => Some(ScriptKind::InputGenerator),
            _ => None,
        }
    }
}

/// Least-privilege capability flags granted to a single script.
///
/// Defaults to read-only (`read_traffic: true`, all mutating / reporting / network flags `false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ScriptPermissions {
    /// Allow reading traffic metadata, headers, and bodies.
    pub read_traffic: bool,
    /// Allow mutating proxied HTTP requests and responses (TrafficHook).
    pub modify_traffic: bool,
    /// Allow reporting scanner findings (PassiveCheck / ActiveCheck).
    pub report_findings: bool,
    /// Allow issuing scoped outbound HTTP requests (ActiveCheck only).
    pub network_send: bool,
}

impl Default for ScriptPermissions {
    fn default() -> Self {
        ScriptPermissions {
            read_traffic: true,
            modify_traffic: false,
            report_findings: false,
            network_send: false,
        }
    }
}

impl ScriptPermissions {
    /// Minimal permissions appropriate for a newly created template of `kind`.
    /// Note that `network_send` stays `false` even for active checks until explicitly opted in.
    pub fn for_kind(kind: ScriptKind) -> Self {
        match kind {
            ScriptKind::TrafficHook => ScriptPermissions {
                read_traffic: true,
                modify_traffic: true,
                report_findings: false,
                network_send: false,
            },
            ScriptKind::PassiveCheck | ScriptKind::ActiveCheck => ScriptPermissions {
                read_traffic: true,
                modify_traffic: false,
                report_findings: true,
                network_send: false,
            },
            ScriptKind::TrafficFilter | ScriptKind::InputGenerator => ScriptPermissions::default(),
        }
    }
}

/// One user-authored Rhai script stored in settings and synced to proxy/scanner/history/intruder.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UserScript {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub kind: ScriptKind,
    pub permissions: ScriptPermissions,
    /// When true, hooks and checks only execute for URLs inside Target > Scope.
    pub in_scope_only: bool,
    pub description: String,
    pub source: String,
}

impl Default for UserScript {
    fn default() -> Self {
        UserScript {
            id: 1,
            name: "Untitled script".into(),
            enabled: false,
            kind: ScriptKind::TrafficHook,
            permissions: ScriptPermissions::default(),
            in_scope_only: true,
            description: String::new(),
            source: String::new(),
        }
    }
}

/// One built-in, practical Rhai script example shipped with ForgeProxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptExample {
    pub kind: ScriptKind,
    pub name: &'static str,
    pub description: &'static str,
    pub source: &'static str,
}

impl ScriptExample {
    /// All built-in examples matching `kind`, in display order.
    pub fn for_kind(kind: ScriptKind) -> impl Iterator<Item = &'static ScriptExample> {
        SCRIPT_EXAMPLES.iter().filter(move |ex| ex.kind == kind)
    }

    /// Primary built-in example for `kind`.
    pub fn default_for_kind(kind: ScriptKind) -> &'static ScriptExample {
        SCRIPT_EXAMPLES
            .iter()
            .find(|ex| ex.kind == kind)
            .unwrap_or(&SCRIPT_EXAMPLES[0])
    }
}

/// Curated library of practical web security and API testing Rhai script examples.
pub const SCRIPT_EXAMPLES: &[ScriptExample] = &[
    // --- TrafficHook ----------------------------------------------------------------------------
    ScriptExample {
        kind: ScriptKind::TrafficHook,
        name: "Sign API requests (SHA-256)",
        description: "Attaches an X-Body-SHA256 digest on write requests, strips conditional cache headers, and logs non-2xx responses.",
        source: r#"// Attach a SHA-256 body digest on mutating requests and bypass 304 cache hits.
fn on_request(req) {
    req.headers = header_remove(req.headers, "If-None-Match");
    req.headers = header_remove(req.headers, "If-Modified-Since");
    if req.method == "POST" || req.method == "PUT" || req.method == "PATCH" {
        let digest = sha256(req.body);
        req.headers = header_set(req.headers, "X-Body-SHA256", digest);
    }
    req
}

fn on_response(resp) {
    if !resp.status.starts_with("2") {
        log(`Non-2xx (${resp.status}) on ${resp.url}`);
    }
    resp
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::TrafficHook,
        name: "Swap Bearer token (authz replay)",
        description: "Replaces the Authorization Bearer token on /api/ requests with a secondary test token to spot broken access control.",
        source: r#"// Replay a privileged session using a low-privilege token to test access control.
fn on_request(req) {
    let low_priv_token = "REPLACE_WITH_LOW_PRIV_TOKEN";
    if req.path.starts_with("/api/") {
        let auth = header_get(req.headers, "Authorization");
        if auth.to_lower().starts_with("bearer ") {
            req.headers = header_set(req.headers, "Authorization", `Bearer ${low_priv_token}`);
            log(`Swapped Bearer token on ${req.method} ${req.path}`);
        }
    }
    req
}

fn on_response(resp) {
    if resp.status.starts_with("200") {
        log(`Authorized 200 OK with swapped token: ${resp.url}`);
    }
    resp
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::TrafficHook,
        name: "Strip CSP & framing headers",
        description: "Removes Content-Security-Policy and X-Frame-Options from proxied responses during client-side and framing tests.",
        source: r#"// Strip response framing and CSP headers while testing client-side behavior.
fn on_response(resp) {
    let csp = header_get(resp.headers, "Content-Security-Policy");
    let xfo = header_get(resp.headers, "X-Frame-Options");
    if csp.len() > 0 || xfo.len() > 0 {
        resp.headers = header_remove(resp.headers, "Content-Security-Policy");
        resp.headers = header_remove(resp.headers, "Content-Security-Policy-Report-Only");
        resp.headers = header_remove(resp.headers, "X-Frame-Options");
        log(`Stripped CSP/XFO on ${resp.url}`);
    }
    resp
}
"#,
    },
    // --- PassiveCheck ---------------------------------------------------------------------------
    ScriptExample {
        kind: ScriptKind::PassiveCheck,
        name: "Check Cache-Control on APIs",
        description: "Flags /api/ responses missing a no-store Cache-Control directive (CWE-524).",
        source: r#"// Flag API responses that allow shared or browser caching of sensitive payloads.
fn check_passive(exchange) {
    if exchange.path.starts_with("/api/") {
        let cc = header_get(exchange.headers, "Cache-Control").to_lower();
        if !cc.contains("no-store") {
            report_cwe(
                524,
                "API response without Cache-Control: no-store",
                "Low",
                "Firm",
                `Response for ${exchange.path} had Cache-Control: "${cc}"`
            );
        }
    }
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::PassiveCheck,
        name: "Detect API keys & secrets",
        description: "Scans response bodies for leaked AWS access keys, PEM private keys, or embedded JWTs (CWE-798).",
        source: r#"// Passively scan responses for high-signal secret and credential patterns.
fn check_passive(exchange) {
    if regex_match("AKIA[0-9A-Z]{16}", exchange.body) {
        report_cwe(
            798,
            "AWS access key ID exposed in response",
            "High",
            "Firm",
            `Matched AKIA key pattern in response body for ${exchange.path}`
        );
    }
    if regex_match("-----BEGIN [A-Z ]*PRIVATE KEY-----", exchange.body) {
        report_cwe(
            321,
            "Private key material exposed in response",
            "High",
            "Certain",
            `Matched PEM private key header in response body for ${exchange.path}`
        );
    }
    if regex_match("eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}", exchange.body) {
        report_cwe(
            200,
            "JWT token observed in response body",
            "Info",
            "Firm",
            `JWT-formatted token found in ${exchange.path}`
        );
    }
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::PassiveCheck,
        name: "Audit permissive CORS headers",
        description: "Flags wildcard/null Access-Control-Allow-Origin paired with Access-Control-Allow-Credentials: true (CWE-942).",
        source: r#"// Audit CORS response headers for overly permissive cross-origin trust.
fn check_passive(exchange) {
    let acao = header_get(exchange.headers, "Access-Control-Allow-Origin").trim();
    let acac = header_get(exchange.headers, "Access-Control-Allow-Credentials").to_lower();
    if acao == "null" && acac == "true" {
        report_cwe(
            942,
            "Permissive CORS trusts null origin with credentials",
            "High",
            "Certain",
            `${exchange.url} returned ACAO: null with ACAC: true`
        );
    } else if acao == "*" && acac == "true" {
        report_cwe(
            942,
            "Wildcard CORS paired with Allow-Credentials",
            "Medium",
            "Certain",
            `${exchange.url} returned ACAO: * with ACAC: true`
        );
    }
}
"#,
    },
    // --- ActiveCheck ----------------------------------------------------------------------------
    ScriptExample {
        kind: ScriptKind::ActiveCheck,
        name: "Audit HTTP methods (OPTIONS / TRACE)",
        description: "Probes OPTIONS for advertised Allow methods and checks whether TRACE is enabled (CWE-16).",
        source: r#"// Enable "Send network requests" before running live active probes.
fn check_active(target) {
    let opt = send_request("OPTIONS", target.url, "", "");
    if opt.ok {
        let allow = header_get(opt.headers, "Allow");
        if allow.len() > 0 {
            report(
                "HTTP methods advertised via OPTIONS",
                "Info",
                "Certain",
                `OPTIONS ${target.url} returned Allow: ${allow}`
            );
        }
    }
    let trace = send_request("TRACE", target.url, "X-Probe: forgeproxy-trace", "");
    if trace.ok && trace.status == 200 && trace.body.contains("forgeproxy-trace") {
        report_cwe(
            16,
            "HTTP TRACE method enabled",
            "Medium",
            "Certain",
            `TRACE ${target.url} echoed request headers with HTTP 200`
        );
    }
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::ActiveCheck,
        name: "Probe CORS origin reflection",
        description: "Sends a scoped GET with an untrusted Origin header to detect reflected ACAO with credentials (CWE-942).",
        source: r#"// Enable "Send network requests" before running live active probes.
fn check_active(target) {
    let probe_origin = "https://untrusted.invalid";
    let resp = send_request("GET", target.url, `Origin: ${probe_origin}`, "");
    if resp.ok {
        let acao = header_get(resp.headers, "Access-Control-Allow-Origin").trim();
        let acac = header_get(resp.headers, "Access-Control-Allow-Credentials").to_lower();
        if acao == probe_origin {
            let sev = if acac == "true" { "High" } else { "Medium" };
            report_cwe(
                942,
                "Arbitrary Origin reflected in CORS header",
                sev,
                "Certain",
                `GET ${target.url} with Origin: ${probe_origin} returned ACAO: ${acao} (ACAC: ${acac})`
            );
        }
    }
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::ActiveCheck,
        name: "Probe X-Forwarded-Host reflection",
        description: "Tests whether X-Forwarded-Host is reflected into redirects or response bodies (CWE-644).",
        source: r#"// Enable "Send network requests" before running live active probes.
fn check_active(target) {
    let canary = "fh-probe.invalid";
    let resp = send_request("GET", target.url, `X-Forwarded-Host: ${canary}`, "");
    if resp.ok {
        let loc = header_get(resp.headers, "Location");
        if loc.contains(canary) || resp.body.contains(canary) {
            report_cwe(
                644,
                "X-Forwarded-Host reflected in response",
                "Medium",
                "Firm",
                `Canary host "${canary}" was reflected by ${target.url} (Location: "${loc}")`
            );
        }
    }
}
"#,
    },
    // --- TrafficFilter --------------------------------------------------------------------------
    ScriptExample {
        kind: ScriptKind::TrafficFilter,
        name: "Focus on API & JSON traffic",
        description: "Keeps /api/ or JSON/GraphQL traffic while hiding static assets (.js, .css, images, fonts).",
        source: r#"// Keep API and JSON responses; hide static front-end assets.
fn matches(row) {
    let p = row.path.to_lower();
    let is_static = p.ends_with(".js") || p.ends_with(".css") || p.ends_with(".png")
        || p.ends_with(".svg") || p.ends_with(".ico") || p.ends_with(".woff2");
    if is_static {
        return false;
    }
    row.path.starts_with("/api/") || row.mime.to_lower().contains("json")
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::TrafficFilter,
        name: "Auth boundaries & 5xx errors",
        description: "Shows 401/403 access-control responses, 5xx server errors, and auth/admin endpoints.",
        source: r#"// Highlight access-control boundaries, auth flows, and server-side errors.
fn matches(row) {
    let code = row.status_code;
    if code == 401 || code == 403 || code >= 500 {
        return true;
    }
    let p = row.path.to_lower();
    p.contains("/auth") || p.contains("/login") || p.contains("/token")
        || p.contains("/oauth") || p.contains("/admin")
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::TrafficFilter,
        name: "State-changing mutations",
        description: "Shows only in-scope POST, PUT, PATCH, and DELETE requests for business-logic and CSRF review.",
        source: r#"// Focus on state-changing HTTP methods inside the current target scope.
fn matches(row) {
    row.in_scope && (
        row.method == "POST" || row.method == "PUT"
            || row.method == "PATCH" || row.method == "DELETE"
    )
}
"#,
    },
    // --- InputGenerator -------------------------------------------------------------------------
    ScriptExample {
        kind: ScriptKind::InputGenerator,
        name: "Zero-padded object IDs",
        description: "Generates lazy zero-padded identifiers (`vec-0001`, `vec-0002`, ...) for sequential ID enumeration.",
        source: r#"// Called lazily for each index 0..count; adjust `prefix` and `width` as needed.
fn item_at(index) {
    let prefix = "vec-";
    let n = (index + 1).to_string();
    while n.len() < 4 {
        n = "0" + n;
    }
    prefix + n
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::InputGenerator,
        name: "Base64 JSON object IDs",
        description: "Generates Base64-encoded JSON identifiers (`{\"id\":1}`, ...) for opaque cursor and GraphQL ID testing.",
        source: r#"// Lazily encode sequential JSON object IDs in Base64 (e.g., Relay/GraphQL cursors).
fn item_at(index) {
    let id = index + 1;
    base64_encode(`{"id":${id}}`)
}
"#,
    },
    ScriptExample {
        kind: ScriptKind::InputGenerator,
        name: "Hashed token sequence (SHA-256)",
        description: "Generates truncated SHA-256 digests of sequential seeds to test predictable token schemes.",
        source: r#"// Lazily hash sequential seeds for testing predictable invite or reset tokens.
fn item_at(index) {
    let seed = `token-${index + 1}`;
    sha256(seed).sub_string(0, 16)
}
"#,
    },
];

impl UserScript {
    /// Create a clean minimal blank skeleton for `kind` (entry-point function + 1-line comment).
    pub fn blank(id: u64, kind: ScriptKind) -> Self {
        let (name, source) = match kind {
            ScriptKind::TrafficHook => (
                "Untitled traffic hook",
                "// Modify `req.headers` or `req.body` and return `req`.\nfn on_request(req) {\n    req\n}\n",
            ),
            ScriptKind::PassiveCheck => (
                "Untitled passive check",
                "// Inspect `exchange` (host, path, url, headers, body) and call `report(...)`.\nfn check_passive(exchange) {\n}\n",
            ),
            ScriptKind::ActiveCheck => (
                "Untitled active check",
                "// Probe `target` (url, host, path) with `send_request(...)` and call `report(...)`.\nfn check_active(target) {\n}\n",
            ),
            ScriptKind::TrafficFilter => (
                "Untitled traffic filter",
                "// Return true to keep `row` in HTTP History and Logger.\nfn matches(row) {\n    true\n}\n",
            ),
            ScriptKind::InputGenerator => (
                "Untitled input generator",
                "// Return the test vector string for 0-based `index`.\nfn item_at(index) {\n    index.to_string()\n}\n",
            ),
        };
        UserScript {
            id,
            name: name.into(),
            enabled: false,
            kind,
            permissions: ScriptPermissions::for_kind(kind),
            in_scope_only: true,
            description: String::new(),
            source: source.into(),
        }
    }

    /// Create a [`UserScript`] initialized from a built-in [`ScriptExample`].
    pub fn from_example(id: u64, example: &ScriptExample) -> Self {
        UserScript {
            id,
            name: example.name.into(),
            enabled: false,
            kind: example.kind,
            permissions: ScriptPermissions::for_kind(example.kind),
            in_scope_only: true,
            description: example.description.into(),
            source: example.source.into(),
        }
    }

    /// Short title of the primary built-in example script for `kind`.
    pub fn example_name(kind: ScriptKind) -> &'static str {
        ScriptExample::default_for_kind(kind).name
    }

    /// Create the primary built-in example script for `kind` with benign, immediately runnable Rhai code.
    pub fn template(id: u64, kind: ScriptKind) -> Self {
        Self::from_example(id, ScriptExample::default_for_kind(kind))
    }
}

/// Response returned to an `ActiveCheck` script by `send_request(...)`.
#[derive(Clone, Debug, Default)]
pub struct ActiveResponse {
    pub status: u16,
    pub headers: String,
    pub body: String,
}

/// Result of running [`test_script_dry_run`] in the Script Manager editor.
#[derive(Clone, Debug)]
pub struct ScriptTestOutcome {
    pub ok: bool,
    pub summary: String,
    pub logs: Vec<String>,
    pub findings: Vec<Finding>,
    pub preview_items: Vec<String>,
}

// --- AST cache ------------------------------------------------------------------------------

fn source_hash(source: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    source.hash(&mut hasher);
    hasher.finish()
}

fn ast_cache() -> &'static Mutex<HashMap<(u64, u64), Arc<AST>>> {
    static CACHE: OnceLock<Mutex<HashMap<(u64, u64), Arc<AST>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn compiled_ast(engine: &Engine, script: &UserScript) -> Result<Arc<AST>, String> {
    let key = (script.id, source_hash(&script.source));
    if let Ok(guard) = ast_cache().lock() {
        if let Some(ast) = guard.get(&key) {
            return Ok(Arc::clone(ast));
        }
    }
    let ast = engine.compile(&script.source).map_err(|e| format!("Compile error: {e}"))?;
    let arc = Arc::new(ast);
    if let Ok(mut guard) = ast_cache().lock() {
        if guard.len() >= AST_CACHE_CAP {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&arc));
    }
    Ok(arc)
}

// --- Sandboxed engine & helper functions ----------------------------------------------------

fn build_base_engine(logs: Arc<Mutex<Vec<String>>>) -> Engine {
    let mut engine = Engine::new();
    engine.set_max_operations(MAX_OPERATIONS);
    engine.set_max_expr_depths(MAX_EXPR_DEPTH, MAX_FUNCTION_EXPR_DEPTH);
    engine.set_max_call_levels(MAX_CALL_LEVELS);
    engine.set_max_string_size(MAX_STRING_SIZE);
    engine.set_max_array_size(MAX_ARRAY_SIZE);
    engine.set_max_map_size(MAX_MAP_SIZE);

    // Route print/debug to the captured log buffer instead of stdout.
    let log_print = Arc::clone(&logs);
    engine.on_print(move |text| push_log(&log_print, text));
    let log_debug = Arc::clone(&logs);
    engine.on_debug(move |text, _, _| push_log(&log_debug, text));
    let log_fn = Arc::clone(&logs);
    engine.register_fn("log", move |msg: &str| push_log(&log_fn, msg));

    // Encoding & hashing helpers.
    engine.register_fn("url_encode", |s: &str| crate::codec::url_encode(s, false));
    engine.register_fn("url_decode", |s: &str| crate::codec::url_decode(s));
    engine.register_fn("base64_encode", |s: &str| {
        crate::codec::base64_encode(s.as_bytes(), false, true)
    });
    engine.register_fn("base64_decode", |s: &str| {
        String::from_utf8_lossy(&crate::codec::base64_decode(s.trim())).into_owned()
    });
    engine.register_fn("hex_encode", |s: &str| crate::codec::hex_encode(s.as_bytes()));
    engine.register_fn("hex_decode", |s: &str| {
        String::from_utf8_lossy(&crate::codec::hex_decode(s.trim())).into_owned()
    });
    engine.register_fn("sha256", |s: &str| {
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        crate::codec::hex_encode(&h.finalize())
    });
    engine.register_fn("md5", |s: &str| {
        let mut h = Md5::new();
        h.update(s.as_bytes());
        crate::codec::hex_encode(&h.finalize())
    });

    // Header & text manipulation helpers.
    engine.register_fn("header_get", |headers: &str, name: &str| header_get(headers, name));
    engine.register_fn("header_set", |headers: &str, name: &str, value: &str| {
        header_set(headers, name, value)
    });
    engine.register_fn("header_remove", |headers: &str, name: &str| header_remove(headers, name));
    engine.register_fn("regex_match", |pattern: &str, text: &str| {
        crate::regex_cache::get(pattern).is_some_and(|re| re.is_match(text))
    });
    engine.register_fn("json_parse", |text: &str| -> Dynamic {
        serde_json::from_str::<serde_json::Value>(text)
            .map(json_to_dynamic)
            .unwrap_or(Dynamic::UNIT)
    });

    engine
}

fn push_log(logs: &Arc<Mutex<Vec<String>>>, msg: &str) {
    let mut guard = logs.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() < MAX_LOG_LINES {
        guard.push(msg.chars().take(512).collect());
    }
}

fn json_to_dynamic(v: serde_json::Value) -> Dynamic {
    match v {
        serde_json::Value::Null => Dynamic::UNIT,
        serde_json::Value::Bool(b) => Dynamic::from(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Dynamic::from(i)
            } else if let Some(u) = n.as_u64() {
                Dynamic::from(u as i64)
            } else if let Some(f) = n.as_f64() {
                Dynamic::from(f)
            } else {
                Dynamic::UNIT
            }
        }
        serde_json::Value::String(s) => Dynamic::from(s),
        serde_json::Value::Array(arr) => {
            let items: Vec<Dynamic> = arr.into_iter().take(MAX_ARRAY_SIZE).map(json_to_dynamic).collect();
            Dynamic::from(items)
        }
        serde_json::Value::Object(obj) => {
            let mut map = Map::new();
            for (k, val) in obj.into_iter().take(MAX_MAP_SIZE) {
                map.insert(k.into(), json_to_dynamic(val));
            }
            Dynamic::from(map)
        }
    }
}

fn strip_crlf(s: &str) -> String {
    s.chars().filter(|&c| c != '\r' && c != '\n' && c != '\0').collect()
}

pub fn header_get(headers: &str, name: &str) -> String {
    let want = name.trim();
    if want.is_empty() {
        return String::new();
    }
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(want) {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

pub fn header_set(headers: &str, name: &str, value: &str) -> String {
    let clean_name = strip_crlf(name).trim().to_string();
    if clean_name.is_empty() || clean_name.contains(':') {
        return headers.to_string();
    }
    let clean_val = strip_crlf(value);
    let mut replaced = false;
    let mut out: Vec<String> = Vec::new();
    for line in headers.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, _)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case(&clean_name) {
                if !replaced {
                    out.push(format!("{clean_name}: {clean_val}"));
                    replaced = true;
                }
                continue;
            }
        }
        out.push(trimmed.to_string());
    }
    if !replaced {
        out.push(format!("{clean_name}: {clean_val}"));
    }
    out.join("\n")
}

pub fn header_remove(headers: &str, name: &str) -> String {
    let want = name.trim();
    if want.is_empty() {
        return headers.to_string();
    }
    headers
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| {
            !l.is_empty()
                && !l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(want))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn sanitize_headers_block(headers: &str) -> String {
    headers
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_end_matches('\r');
            let (k, v) = trimmed.split_once(':')?;
            let k = strip_crlf(k).trim().to_string();
            if k.is_empty() {
                return None;
            }
            let v = strip_crlf(v);
            Some(format!("{k}:{}", v))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn ast_has_fn(ast: &AST, name: &str, arity: usize) -> bool {
    ast.iter_functions().any(|f| f.name == name && f.params.len() == arity)
}

// --- Public execution APIs ------------------------------------------------------------------

/// Verify that `source` parses and compiles cleanly under the sandboxed engine.
pub fn compile_check(source: &str) -> Result<(), String> {
    let engine = build_base_engine(Arc::new(Mutex::new(Vec::new())));
    engine.compile(source).map(|_| ()).map_err(|e| e.to_string())
}

/// Run all enabled `TrafficHook` scripts that grant `modify_traffic` on an outgoing HTTP request.
/// Returns `(updated_headers_text, updated_body_text, diagnostic_messages)`.
pub fn run_request_hooks(
    scripts: &[UserScript],
    url: &str,
    in_scope: bool,
    method: &str,
    path: &str,
    headers_text: &str,
    body_text: &str,
) -> (String, String, Vec<String>) {
    let mut cur_headers = headers_text.to_string();
    let mut cur_body = body_text.to_string();
    let mut messages = Vec::new();

    for script in scripts {
        if !script.enabled || script.kind != ScriptKind::TrafficHook {
            continue;
        }
        if script.in_scope_only && !in_scope {
            continue;
        }
        if !script.permissions.read_traffic || !script.permissions.modify_traffic {
            continue;
        }
        let logs = Arc::new(Mutex::new(Vec::new()));
        let engine = build_base_engine(Arc::clone(&logs));
        let ast = match compiled_ast(&engine, script) {
            Ok(a) => a,
            Err(e) => {
                messages.push(format!("Script '{}': {e}", script.name));
                continue;
            }
        };
        if !ast_has_fn(&ast, "on_request", 1) {
            continue;
        }
        let mut req_map = Map::new();
        req_map.insert("url".into(), Dynamic::from(url.to_string()));
        req_map.insert("method".into(), Dynamic::from(method.to_string()));
        req_map.insert("path".into(), Dynamic::from(path.to_string()));
        req_map.insert("headers".into(), Dynamic::from(cur_headers.clone()));
        req_map.insert("body".into(), Dynamic::from(cur_body.clone()));

        let mut scope = Scope::new();
        match engine.call_fn::<Dynamic>(&mut scope, &ast, "on_request", (req_map,)) {
            Ok(val) => {
                if let Some(map) = val.try_cast::<Map>() {
                    if let Some(h) = map.get("headers").and_then(|v| v.clone().into_string().ok()) {
                        cur_headers = sanitize_headers_block(&h);
                    }
                    if let Some(b) = map.get("body").and_then(|v| v.clone().into_string().ok()) {
                        cur_body = b;
                    }
                }
            }
            Err(e) => messages.push(format!("Script '{}' on_request error: {e}", script.name)),
        }
        for line in logs.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            messages.push(format!("Script '{}': {line}", script.name));
        }
    }

    (cur_headers, cur_body, messages)
}

/// Run all enabled `TrafficHook` scripts that grant `modify_traffic` on an incoming HTTP response.
/// Returns `(updated_headers_text, updated_body_text, diagnostic_messages)`.
pub fn run_response_hooks(
    scripts: &[UserScript],
    url: &str,
    in_scope: bool,
    status: &str,
    headers_text: &str,
    body_text: &str,
) -> (String, String, Vec<String>) {
    let mut cur_headers = headers_text.to_string();
    let mut cur_body = body_text.to_string();
    let mut messages = Vec::new();

    for script in scripts {
        if !script.enabled || script.kind != ScriptKind::TrafficHook {
            continue;
        }
        if script.in_scope_only && !in_scope {
            continue;
        }
        if !script.permissions.read_traffic || !script.permissions.modify_traffic {
            continue;
        }
        let logs = Arc::new(Mutex::new(Vec::new()));
        let engine = build_base_engine(Arc::clone(&logs));
        let ast = match compiled_ast(&engine, script) {
            Ok(a) => a,
            Err(e) => {
                messages.push(format!("Script '{}': {e}", script.name));
                continue;
            }
        };
        if !ast_has_fn(&ast, "on_response", 1) {
            continue;
        }
        let mut resp_map = Map::new();
        resp_map.insert("url".into(), Dynamic::from(url.to_string()));
        resp_map.insert("status".into(), Dynamic::from(status.to_string()));
        resp_map.insert("headers".into(), Dynamic::from(cur_headers.clone()));
        resp_map.insert("body".into(), Dynamic::from(cur_body.clone()));

        let mut scope = Scope::new();
        match engine.call_fn::<Dynamic>(&mut scope, &ast, "on_response", (resp_map,)) {
            Ok(val) => {
                if let Some(map) = val.try_cast::<Map>() {
                    if let Some(h) = map.get("headers").and_then(|v| v.clone().into_string().ok()) {
                        cur_headers = sanitize_headers_block(&h);
                    }
                    if let Some(b) = map.get("body").and_then(|v| v.clone().into_string().ok()) {
                        cur_body = b;
                    }
                }
            }
            Err(e) => messages.push(format!("Script '{}' on_response error: {e}", script.name)),
        }
        for line in logs.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            messages.push(format!("Script '{}': {line}", script.name));
        }
    }

    (cur_headers, cur_body, messages)
}

fn push_script_finding(
    findings: &Arc<Mutex<Vec<Finding>>>,
    logs: &Arc<Mutex<Vec<String>>>,
    cap_warned: &Arc<AtomicBool>,
    mut finding: Finding,
) {
    let mut guard = findings.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_SCRIPT_FINDINGS {
        if !cap_warned.swap(true, Ordering::Relaxed) {
            let mut log_guard = logs.lock().unwrap_or_else(|e| e.into_inner());
            if log_guard.len() < MAX_LOG_LINES {
                log_guard.push(format!(
                    "Finding limit reached ({MAX_SCRIPT_FINDINGS}); additional findings from this script were dropped."
                ));
            }
        }
        return;
    }
    finding.populate_highlights();
    guard.push(finding);
}

fn parse_cwe_dynamic(v: &Dynamic) -> u32 {
    if let Ok(n) = v.as_int() {
        return u32::try_from(n.max(0)).unwrap_or(NO_CWE);
    }
    if let Ok(s) = v.clone().into_string() {
        let trimmed = s.trim();
        let digits = trimmed
            .strip_prefix("CWE-")
            .or_else(|| trimmed.strip_prefix("cwe-"))
            .unwrap_or(trimmed)
            .trim();
        if let Ok(n) = digits.parse::<u32>() {
            return n;
        }
    }
    NO_CWE
}

fn map_str(map: &Map, key: &str) -> Option<String> {
    map.get(key)
        .and_then(|v| v.clone().into_string().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn register_report_fns(
    engine: &mut Engine,
    findings: Arc<Mutex<Vec<Finding>>>,
    logs: Arc<Mutex<Vec<String>>>,
    host: String,
    path: String,
    allow_report: bool,
) {
    let cap_warned = Arc::new(AtomicBool::new(false));
    let f1 = Arc::clone(&findings);
    let l1 = Arc::clone(&logs);
    let cw1 = Arc::clone(&cap_warned);
    let h1 = host.clone();
    let p1 = path.clone();
    engine.register_fn("report", move |name: &str, severity: &str, confidence: &str, detail: &str| {
        if !allow_report || name.trim().is_empty() {
            return;
        }
        let sev = Severity::from_name(severity);
        push_script_finding(
            &f1,
            &l1,
            &cw1,
            Finding {
                cwe: NO_CWE,
                name: name.trim().to_string(),
                severity: sev,
                original_severity: Some(sev),
                confidence: Confidence::from_name(confidence),
                host: h1.clone(),
                path: p1.clone(),
                detail: detail.to_string(),
                ..Default::default()
            },
        );
    });

    let f2 = Arc::clone(&findings);
    let l2 = Arc::clone(&logs);
    let cw2 = Arc::clone(&cap_warned);
    let h2 = host.clone();
    let p2 = path.clone();
    engine.register_fn(
        "report_cwe",
        move |cwe: i64, name: &str, severity: &str, confidence: &str, detail: &str| {
            if !allow_report || name.trim().is_empty() {
                return;
            }
            let sev = Severity::from_name(severity);
            push_script_finding(
                &f2,
                &l2,
                &cw2,
                Finding {
                    cwe: u32::try_from(cwe.max(0)).unwrap_or(NO_CWE),
                    name: name.trim().to_string(),
                    severity: sev,
                    original_severity: Some(sev),
                    confidence: Confidence::from_name(confidence),
                    host: h2.clone(),
                    path: p2.clone(),
                    detail: detail.to_string(),
                    ..Default::default()
                },
            );
        },
    );

    engine.register_fn("report_finding", move |map: Map| {
        if !allow_report {
            return;
        }
        let Some(name) = map_str(&map, "name").or_else(|| map_str(&map, "title")) else {
            return;
        };
        let sev = map_str(&map, "severity")
            .map(|s| Severity::from_name(&s))
            .unwrap_or(Severity::Info);
        let conf = map_str(&map, "confidence")
            .map(|c| Confidence::from_name(&c))
            .unwrap_or(Confidence::Firm);
        let cwe = map.get("cwe").map(parse_cwe_dynamic).unwrap_or(NO_CWE);
        let detail = map_str(&map, "detail")
            .or_else(|| map_str(&map, "description"))
            .unwrap_or_default();
        let finding = Finding {
            cwe,
            name,
            severity: sev,
            original_severity: Some(sev),
            confidence: conf,
            scheme: map_str(&map, "scheme")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default(),
            host: map_str(&map, "host").unwrap_or_else(|| host.clone()),
            method: map_str(&map, "method")
                .map(|m| m.to_ascii_uppercase())
                .unwrap_or_default(),
            path: map_str(&map, "path").unwrap_or_else(|| path.clone()),
            detail,
            remediation: map_str(&map, "remediation").unwrap_or_default(),
            request: map
                .get("request")
                .and_then(|v| v.clone().into_string().ok())
                .unwrap_or_default(),
            response: map
                .get("response")
                .and_then(|v| v.clone().into_string().ok())
                .unwrap_or_default(),
            point: map_str(&map, "point").unwrap_or_default(),
            payload: map_str(&map, "payload").unwrap_or_default(),
            ..Default::default()
        };
        push_script_finding(&findings, &logs, &cap_warned, finding);
    });
}

/// Run all enabled `PassiveCheck` scripts with `report_findings` permission against one HTTP response.
pub fn run_passive_checks(
    scripts: &[UserScript],
    host: &str,
    path: &str,
    secure: bool,
    headers: &[(String, String)],
    body: &str,
    in_scope: bool,
) -> (Vec<Finding>, Vec<String>) {
    let mut all_findings = Vec::new();
    let mut messages = Vec::new();
    if scripts.is_empty() {
        return (all_findings, messages);
    }

    let scheme = if secure { "https" } else { "http" };
    let url = format!("{scheme}://{host}{path}");
    let headers_joined = headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");

    for script in scripts {
        if !script.enabled || script.kind != ScriptKind::PassiveCheck {
            continue;
        }
        if script.in_scope_only && !in_scope {
            continue;
        }
        if !script.permissions.read_traffic || !script.permissions.report_findings {
            continue;
        }
        let logs = Arc::new(Mutex::new(Vec::new()));
        let findings = Arc::new(Mutex::new(Vec::new()));
        let mut engine = build_base_engine(Arc::clone(&logs));
        register_report_fns(
            &mut engine,
            Arc::clone(&findings),
            Arc::clone(&logs),
            host.to_string(),
            path.to_string(),
            true,
        );

        let ast = match compiled_ast(&engine, script) {
            Ok(a) => a,
            Err(e) => {
                messages.push(format!("Passive script '{}': {e}", script.name));
                continue;
            }
        };
        if !ast_has_fn(&ast, "check_passive", 1) {
            continue;
        }

        let mut exchange = Map::new();
        exchange.insert("host".into(), Dynamic::from(host.to_string()));
        exchange.insert("path".into(), Dynamic::from(path.to_string()));
        exchange.insert("url".into(), Dynamic::from(url.clone()));
        exchange.insert("secure".into(), Dynamic::from(secure));
        exchange.insert("headers".into(), Dynamic::from(headers_joined.clone()));
        exchange.insert("body".into(), Dynamic::from(body.to_string()));

        let mut scope = Scope::new();
        if let Err(e) = engine.call_fn::<Dynamic>(&mut scope, &ast, "check_passive", (exchange,)) {
            messages.push(format!("Passive script '{}' error: {e}", script.name));
        }
        all_findings.extend(findings.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
        for line in logs.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            messages.push(format!("Passive script '{}': {line}", script.name));
        }
    }

    (all_findings, messages)
}

/// Run all enabled `ActiveCheck` scripts against a scan target URL.
///
/// Outbound requests via `send_request(method, url, headers_text, body)` are allowed ONLY when:
/// 1. The script explicitly grants `permissions.network_send == true`.
/// 2. `in_scope_fn(url)` returns `true`.
/// 3. The script has sent fewer than [`MAX_ACTIVE_REQUESTS`] requests in this invocation.
pub fn run_active_checks<F, S>(
    scripts: &[UserScript],
    base_url: &str,
    host: &str,
    path: &str,
    in_scope_fn: S,
    send_fn: F,
) -> (Vec<Finding>, Vec<String>)
where
    S: Fn(&str) -> bool + Send + Sync + 'static,
    F: Fn(&str, &str, Vec<(String, String)>, &str) -> Result<ActiveResponse, String> + Send + Sync + 'static,
{
    let never_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    run_active_checks_with_stop(scripts, base_url, host, path, never_stop, in_scope_fn, send_fn)
}

/// Same as [`run_active_checks`], honoring `stop` between scripts, during Rhai bytecode execution,
/// and before outbound `send_request` calls.
pub fn run_active_checks_with_stop<F, S>(
    scripts: &[UserScript],
    base_url: &str,
    host: &str,
    path: &str,
    stop: Arc<std::sync::atomic::AtomicBool>,
    in_scope_fn: S,
    send_fn: F,
) -> (Vec<Finding>, Vec<String>)
where
    S: Fn(&str) -> bool + Send + Sync + 'static,
    F: Fn(&str, &str, Vec<(String, String)>, &str) -> Result<ActiveResponse, String> + Send + Sync + 'static,
{
    use std::sync::atomic::Ordering;
    let mut all_findings = Vec::new();
    let mut messages = Vec::new();
    if scripts.is_empty() || stop.load(Ordering::Relaxed) {
        return (all_findings, messages);
    }

    let in_scope_arc: Arc<S> = Arc::new(in_scope_fn);
    let send_arc: Arc<F> = Arc::new(send_fn);
    let base_in_scope = in_scope_arc(base_url);

    for script in scripts {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if !script.enabled || script.kind != ScriptKind::ActiveCheck {
            continue;
        }
        if script.in_scope_only && !base_in_scope {
            continue;
        }
        if !script.permissions.read_traffic || !script.permissions.report_findings {
            continue;
        }

        let logs = Arc::new(Mutex::new(Vec::new()));
        let findings = Arc::new(Mutex::new(Vec::new()));
        let mut engine = build_base_engine(Arc::clone(&logs));
        let stop_progress = Arc::clone(&stop);
        engine.on_progress(move |_| {
            if stop_progress.load(Ordering::Relaxed) {
                Some(Dynamic::from("Cancelled: scan stopped"))
            } else {
                None
            }
        });
        register_report_fns(
            &mut engine,
            Arc::clone(&findings),
            Arc::clone(&logs),
            host.to_string(),
            path.to_string(),
            true,
        );

        let allow_net = script.permissions.network_send;
        let sent_count = Arc::new(Mutex::new(0usize));
        let in_scope_cb = Arc::clone(&in_scope_arc);
        let send_cb = Arc::clone(&send_arc);
        let stop_cb = Arc::clone(&stop);
        engine.register_fn("send_request", move |method: &str, url: &str, headers_text: &str, body: &str| -> Map {
            let mut out = Map::new();
            out.insert("ok".into(), Dynamic::from(false));
            out.insert("status".into(), Dynamic::from(0_i64));
            out.insert("headers".into(), Dynamic::from(String::new()));
            out.insert("body".into(), Dynamic::from(String::new()));

            if stop_cb.load(Ordering::Relaxed) {
                out.insert("error".into(), Dynamic::from("Cancelled: scan stopped".to_string()));
                return out;
            }
            if !allow_net {
                out.insert("error".into(), Dynamic::from("Permission denied: network_send is disabled".to_string()));
                return out;
            }
            if !in_scope_cb(url) {
                out.insert("error".into(), Dynamic::from("Blocked: target URL is out of scope".to_string()));
                return out;
            }
            {
                let mut count = sent_count.lock().unwrap_or_else(|e| e.into_inner());
                if *count >= MAX_ACTIVE_REQUESTS {
                    out.insert(
                        "error".into(),
                        Dynamic::from(format!("Request limit reached ({MAX_ACTIVE_REQUESTS})")),
                    );
                    return out;
                }
                *count += 1;
            }

            let parsed_headers: Vec<(String, String)> = headers_text
                .lines()
                .filter_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    let k = strip_crlf(k).trim().to_string();
                    if k.is_empty() {
                        return None;
                    }
                    Some((k, strip_crlf(v).trim().to_string()))
                })
                .collect();

            match send_cb(method.trim(), url.trim(), parsed_headers, body) {
                Ok(resp) => {
                    out.insert("ok".into(), Dynamic::from(true));
                    out.insert("status".into(), Dynamic::from(resp.status as i64));
                    out.insert("headers".into(), Dynamic::from(resp.headers));
                    out.insert("body".into(), Dynamic::from(resp.body));
                    out.insert("error".into(), Dynamic::from(String::new()));
                }
                Err(err) => {
                    out.insert("error".into(), Dynamic::from(err));
                }
            }
            out
        });

        let ast = match compiled_ast(&engine, script) {
            Ok(a) => a,
            Err(e) => {
                messages.push(format!("Active script '{}': {e}", script.name));
                continue;
            }
        };
        if !ast_has_fn(&ast, "check_active", 1) {
            continue;
        }

        let mut target = Map::new();
        target.insert("url".into(), Dynamic::from(base_url.to_string()));
        target.insert("host".into(), Dynamic::from(host.to_string()));
        target.insert("path".into(), Dynamic::from(path.to_string()));

        let mut scope = Scope::new();
        if let Err(e) = engine.call_fn::<Dynamic>(&mut scope, &ast, "check_active", (target,)) {
            messages.push(format!("Active script '{}' error: {e}", script.name));
        }
        all_findings.extend(findings.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
        for line in logs.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            messages.push(format!("Active script '{}': {line}", script.name));
        }
    }

    (all_findings, messages)
}

/// True when any enabled `TrafficFilter` script is active.
pub fn has_active_traffic_filters(scripts: &[UserScript]) -> bool {
    scripts.iter().any(|s| s.enabled && s.kind == ScriptKind::TrafficFilter && s.permissions.read_traffic)
}

/// Evaluate all enabled `TrafficFilter` scripts against a history row.
/// Returns `true` when no filter scripts are active or every active filter script returns `true`.
pub fn run_traffic_filters(scripts: &[UserScript], row: &EntryRow, in_scope: bool) -> bool {
    let active: Vec<&UserScript> = scripts
        .iter()
        .filter(|s| s.enabled && s.kind == ScriptKind::TrafficFilter && s.permissions.read_traffic)
        .collect();
    if active.is_empty() {
        return true;
    }

    let mut row_map = Map::new();
    row_map.insert("id".into(), Dynamic::from(row.id as i64));
    row_map.insert("method".into(), Dynamic::from(row.method.clone()));
    row_map.insert("host".into(), Dynamic::from(row.host.clone()));
    row_map.insert("path".into(), Dynamic::from(row.path.clone()));
    row_map.insert("url".into(), Dynamic::from(row.url.clone()));
    row_map.insert("status".into(), Dynamic::from(row.status.clone()));
    row_map.insert("status_code".into(), Dynamic::from(row.status_code().unwrap_or(0) as i64));
    row_map.insert("length".into(), Dynamic::from(row.length as i64));
    row_map.insert("mime".into(), Dynamic::from(row.mime.clone()));
    row_map.insert("protocol".into(), Dynamic::from(row.protocol.clone()));
    row_map.insert("tool".into(), Dynamic::from(row.tool.clone()));
    row_map.insert("comment".into(), Dynamic::from(row.comment.clone()));
    row_map.insert("note".into(), Dynamic::from(row.comment.clone()));
    row_map.insert("in_scope".into(), Dynamic::from(in_scope));

    for script in active {
        if script.in_scope_only && !in_scope {
            return false;
        }
        let engine = build_base_engine(Arc::new(Mutex::new(Vec::new())));
        let Ok(ast) = compiled_ast(&engine, script) else {
            continue;
        };
        if !ast_has_fn(&ast, "matches", 1) {
            continue;
        }
        let mut scope = Scope::new();
        match engine.call_fn::<bool>(&mut scope, &ast, "matches", (row_map.clone(),)) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(_) => return false,
        }
    }
    true
}

/// Lazily evaluate index `index` of an `InputGenerator` script (for Intruder input iteration sets).
pub fn run_input_generator_item(
    script: &UserScript,
    index: usize,
    count: usize,
) -> Result<Option<String>, String> {
    if script.kind != ScriptKind::InputGenerator {
        return Err(format!("Script '{}' is not an Input generator", script.name));
    }
    if index >= count {
        return Ok(None);
    }
    let engine = build_base_engine(Arc::new(Mutex::new(Vec::new())));
    let ast = compiled_ast(&engine, script)?;
    let mut scope = Scope::new();
    if ast_has_fn(&ast, "item_at", 1) {
        let val = engine
            .call_fn::<Dynamic>(&mut scope, &ast, "item_at", (index as i64,))
            .map_err(|e| format!("item_at({index}) error: {e}"))?;
        if val.is_unit() {
            return Ok(None);
        }
        return Ok(Some(val.to_string()));
    }
    if ast_has_fn(&ast, "generate", 1) {
        let bounded = count.min(MAX_ARRAY_SIZE) as i64;
        let arr = engine
            .call_fn::<rhai::Array>(&mut scope, &ast, "generate", (bounded,))
            .map_err(|e| format!("generate({bounded}) error: {e}"))?;
        return Ok(arr.get(index).map(|v| v.to_string()));
    }
    Err("Input generator must define `fn item_at(index)` or `fn generate(count)`".into())
}

/// Preview the first `preview_count` items generated by an `InputGenerator` script.
pub fn run_input_generator_preview(script: &UserScript, preview_count: usize) -> Result<Vec<String>, String> {
    let mut items = Vec::with_capacity(preview_count);
    for i in 0..preview_count {
        match run_input_generator_item(script, i, preview_count)? {
            Some(v) => items.push(v),
            None => break,
        }
    }
    Ok(items)
}

/// Result of importing a `.rhai` source file.
///
/// The returned `script` always starts disabled with safe read-only [`ScriptPermissions::default()`]
/// and `in_scope_only = true`. If the file contained a `// @permissions ...` metadata header, the
/// parsed flags are exposed in `requested_permissions` so the UI can inform the user without
/// auto-granting elevated permissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedScript {
    pub script: UserScript,
    pub requested_permissions: Option<ScriptPermissions>,
}

fn parse_meta_header_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("//")?.trim();
    let rest = rest.strip_prefix('@')?;
    let mut parts = rest.splitn(2, char::is_whitespace);
    let key = parts.next()?.trim();
    let value = parts.next().unwrap_or("").trim();
    Some((key, value))
}

fn format_meta_permissions(perms: ScriptPermissions) -> String {
    let mut flags = Vec::new();
    if perms.read_traffic {
        flags.push("read_traffic");
    }
    if perms.modify_traffic {
        flags.push("modify_traffic");
    }
    if perms.report_findings {
        flags.push("report_findings");
    }
    if perms.network_send {
        flags.push("network_send");
    }
    if flags.is_empty() {
        "none".into()
    } else {
        flags.join(", ")
    }
}

fn parse_meta_permissions(raw: &str) -> ScriptPermissions {
    let mut perms = ScriptPermissions {
        read_traffic: false,
        modify_traffic: false,
        report_findings: false,
        network_send: false,
    };
    for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        match token.trim().to_ascii_lowercase().as_str() {
            "read_traffic" | "read" => perms.read_traffic = true,
            "modify_traffic" | "modify" => perms.modify_traffic = true,
            "report_findings" | "report" => perms.report_findings = true,
            "network_send" | "network" => perms.network_send = true,
            _ => {}
        }
    }
    perms
}

fn strip_leading_meta_headers(source: &str) -> String {
    let mut lines = source.lines().peekable();
    let mut stripped_any = false;
    while let Some(&line) = lines.peek() {
        if let Some((key, _)) = parse_meta_header_line(line) {
            if key.eq_ignore_ascii_case("kind") || key.eq_ignore_ascii_case("permissions") {
                lines.next();
                stripped_any = true;
                continue;
            }
        }
        break;
    }
    if !stripped_any {
        return source.to_string();
    }
    // Consume one optional blank separator line after metadata headers.
    if matches!(lines.peek(), Some(l) if l.trim().is_empty()) {
        lines.next();
    }
    let mut out = lines.collect::<Vec<_>>().join("\n");
    if source.ends_with('\n') && !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Detect a script's [`ScriptKind`] from leading `// @kind` metadata or its entry-point function.
pub fn detect_script_kind(source: &str) -> Option<ScriptKind> {
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((key, value)) = parse_meta_header_line(trimmed) {
            if key.eq_ignore_ascii_case("kind") {
                if let Some(kind) = ScriptKind::from_meta_key(value) {
                    return Some(kind);
                }
            }
            continue;
        }
        if !trimmed.starts_with("//") {
            break;
        }
    }

    let engine = build_base_engine(Arc::new(Mutex::new(Vec::new())));
    if let Ok(ast) = engine.compile(source) {
        if ast_has_fn(&ast, "on_request", 1) || ast_has_fn(&ast, "on_response", 1) {
            return Some(ScriptKind::TrafficHook);
        }
        if ast_has_fn(&ast, "check_passive", 1) {
            return Some(ScriptKind::PassiveCheck);
        }
        if ast_has_fn(&ast, "check_active", 1) {
            return Some(ScriptKind::ActiveCheck);
        }
        if ast_has_fn(&ast, "matches", 1) {
            return Some(ScriptKind::TrafficFilter);
        }
        if ast_has_fn(&ast, "item_at", 1) || ast_has_fn(&ast, "generate", 1) {
            return Some(ScriptKind::InputGenerator);
        }
        return None;
    }

    // Fallback scan for drafts with syntax errors.
    for line in source.lines() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix("fn ") else { continue };
        let fn_name = rest.trim_start().split('(').next().unwrap_or("").trim();
        match fn_name {
            "on_request" | "on_response" => return Some(ScriptKind::TrafficHook),
            "check_passive" => return Some(ScriptKind::PassiveCheck),
            "check_active" => return Some(ScriptKind::ActiveCheck),
            "matches" => return Some(ScriptKind::TrafficFilter),
            "item_at" | "generate" => return Some(ScriptKind::InputGenerator),
            _ => {}
        }
    }
    None
}

/// Format a [`UserScript`] as a `.rhai` file with `// @kind` and `// @permissions` headers.
pub fn export_rhai_source(script: &UserScript) -> String {
    let body = strip_leading_meta_headers(&script.source);
    let kind_key = script.kind.as_meta_key();
    let perms = format_meta_permissions(script.permissions);
    if body.trim().is_empty() {
        format!("// @kind {kind_key}\n// @permissions {perms}\n")
    } else {
        format!("// @kind {kind_key}\n// @permissions {perms}\n\n{body}")
    }
}

/// Import a `.rhai` source file into a new disabled [`UserScript`] with safe read-only defaults.
///
/// Auto-detects `ScriptKind` from `// @kind` or the entry-point function, falling back to
/// [`ScriptKind::TrafficHook`]. Never auto-grants elevated permissions.
pub fn import_rhai_source(
    id: u64,
    name: String,
    description: String,
    raw_source: &str,
) -> ImportedScript {
    let mut requested_permissions = None;
    for line in raw_source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((key, value)) = parse_meta_header_line(trimmed) {
            if key.eq_ignore_ascii_case("permissions") {
                requested_permissions = Some(parse_meta_permissions(value));
            }
            continue;
        }
        if !trimmed.starts_with("//") {
            break;
        }
    }

    let kind = detect_script_kind(raw_source).unwrap_or(ScriptKind::TrafficHook);
    let source = strip_leading_meta_headers(raw_source);

    ImportedScript {
        script: UserScript {
            id,
            name,
            enabled: false,
            kind,
            permissions: ScriptPermissions::default(),
            in_scope_only: true,
            description,
            source,
        },
        requested_permissions,
    }
}

fn split_http_message(raw: &str) -> (String, String) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    // Skip HTTP request/status start-line when present (no ':' or starts with "HTTP/").
    let header_lines: Vec<&str> = if first.starts_with("HTTP/") || !first.contains(':') {
        lines.collect()
    } else {
        std::iter::once(first).chain(lines).collect()
    };
    let headers = header_lines
        .into_iter()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    (headers, body.to_string())
}

fn parse_header_pairs(headers_block: &str) -> Vec<(String, String)> {
    headers_block
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() {
                None
            } else {
                Some((k.to_string(), v.trim().to_string()))
            }
        })
        .collect()
}

fn exchange_url(entry: &HttpEntry) -> String {
    if !entry.url.trim().is_empty() {
        return entry.url.clone();
    }
    let path = if entry.path.is_empty() { "/" } else { entry.path.as_str() };
    format!("https://{}{}", entry.host, path)
}

/// Compile and execute `script` against a safe synthetic sample so the Script Manager can verify
/// syntax, runtime behavior, permissions, and output immediately without sending live traffic.
pub fn test_script_dry_run(script: &UserScript) -> ScriptTestOutcome {
    test_script_dry_run_with_exchange(script, None)
}

/// Compile and execute `script` against either a real captured [`HttpEntry`] or a synthetic sample.
/// Never sends live network traffic (active checks receive a loopback response from the exchange
/// or synthetic stub).
pub fn test_script_dry_run_with_exchange(
    script: &UserScript,
    exchange: Option<&HttpEntry>,
) -> ScriptTestOutcome {
    if let Err(err) = compile_check(&script.source) {
        return ScriptTestOutcome {
            ok: false,
            summary: format!("Compile error: {err}"),
            logs: Vec::new(),
            findings: Vec::new(),
            preview_items: Vec::new(),
        };
    }

    // Temporarily run as enabled so a user can test a draft script before enabling it globally.
    let mut draft = script.clone();
    draft.enabled = true;
    draft.in_scope_only = false;

    match draft.kind {
        ScriptKind::TrafficHook => {
            if !draft.permissions.modify_traffic {
                return ScriptTestOutcome {
                    ok: true,
                    summary: "Compiled OK. Note: 'Modify traffic' permission is off, so live hooks will be skipped until enabled.".into(),
                    logs: Vec::new(),
                    findings: Vec::new(),
                    preview_items: Vec::new(),
                };
            }
            let (url, method, path, req_headers, req_body, status, resp_headers, resp_body, label) =
                match exchange {
                    Some(entry) => {
                        let req_text = entry.request.text();
                        let resp_text = entry.response.text();
                        let (req_h, req_b) = split_http_message(&req_text);
                        let (resp_h, resp_b) = split_http_message(&resp_text);
                        let url = exchange_url(entry);
                        let method = if entry.method.is_empty() { "GET".into() } else { entry.method.clone() };
                        let path = if entry.path.is_empty() { "/".into() } else { entry.path.clone() };
                        let status = if entry.status.is_empty() { "200 OK".into() } else { entry.status.clone() };
                        let label = format!("#{} {} {}", entry.id, method, path);
                        (url, method, path, req_h, req_b, status, resp_h, resp_b, label)
                    }
                    None => (
                        "https://example.test/api/items".into(),
                        "GET".into(),
                        "/api/items".into(),
                        "Host: example.test\nAccept: application/json".into(),
                        String::new(),
                        "200 OK".into(),
                        "Content-Type: application/json".into(),
                        "{\"ok\":true}".into(),
                        "synthetic exchange".into(),
                    ),
                };
            let (req_h, req_b, mut logs) = run_request_hooks(
                &[draft.clone()],
                &url,
                true,
                &method,
                &path,
                &req_headers,
                &req_body,
            );
            let (resp_h, _resp_b, resp_logs) = run_response_hooks(
                &[draft],
                &url,
                true,
                &status,
                &resp_headers,
                &resp_body,
            );
            logs.extend(resp_logs);
            let preview_items = vec![
                format!("Request headers:\n{req_h}"),
                if req_b.is_empty() {
                    format!("Response headers:\n{resp_h}")
                } else {
                    format!("Request body:\n{req_b}\nResponse headers:\n{resp_h}")
                },
            ];
            ScriptTestOutcome {
                ok: true,
                summary: format!("Compiled & ran TrafficHook dry run against {label}."),
                logs,
                findings: Vec::new(),
                preview_items,
            }
        }
        ScriptKind::PassiveCheck => {
            if !draft.permissions.report_findings {
                return ScriptTestOutcome {
                    ok: true,
                    summary: "Compiled OK. Note: 'Report findings' permission is off, so no findings can be reported.".into(),
                    logs: Vec::new(),
                    findings: Vec::new(),
                    preview_items: Vec::new(),
                };
            }
            let (host, path, secure, headers, body, label) = match exchange {
                Some(entry) => {
                    let resp_text = entry.response.text();
                    let (resp_h, resp_b) = split_http_message(&resp_text);
                    let url = exchange_url(entry);
                    let secure = !url.starts_with("http://");
                    let path = if entry.path.is_empty() { "/".into() } else { entry.path.clone() };
                    let label = format!("against #{} {}{}", entry.id, entry.host, path);
                    (entry.host.clone(), path, secure, parse_header_pairs(&resp_h), resp_b, label)
                }
                None => (
                    "example.test".into(),
                    "/api/items".into(),
                    true,
                    vec![
                        ("Content-Type".into(), "application/json".into()),
                        ("Cache-Control".into(), "public, max-age=60".into()),
                    ],
                    "{\"items\":[]}".into(),
                    "against synthetic exchange".into(),
                ),
            };
            let (findings, logs) = run_passive_checks(
                &[draft],
                &host,
                &path,
                secure,
                &headers,
                &body,
                true,
            );
            ScriptTestOutcome {
                ok: true,
                summary: format!("Compiled & ran PassiveCheck dry run {label}: {} finding(s).", findings.len()),
                logs,
                findings,
                preview_items: Vec::new(),
            }
        }
        ScriptKind::ActiveCheck => {
            if !draft.permissions.report_findings {
                return ScriptTestOutcome {
                    ok: true,
                    summary: "Compiled OK. Note: 'Report findings' permission is off, so no findings can be reported.".into(),
                    logs: Vec::new(),
                    findings: Vec::new(),
                    preview_items: Vec::new(),
                };
            }
            let (url, host, path, loopback, label) = match exchange {
                Some(entry) => {
                    let resp_text = entry.response.text();
                    let (resp_h, resp_b) = split_http_message(&resp_text);
                    let url = exchange_url(entry);
                    let path = if entry.path.is_empty() { "/".into() } else { entry.path.clone() };
                    let status = entry.status_code().unwrap_or(200);
                    let label = format!("against #{} {}{} (recorded response)", entry.id, entry.host, path);
                    (
                        url,
                        entry.host.clone(),
                        path,
                        ActiveResponse { status, headers: resp_h, body: resp_b },
                        label,
                    )
                }
                None => (
                    "https://example.test/api/items".into(),
                    "example.test".into(),
                    "/api/items".into(),
                    ActiveResponse {
                        status: 200,
                        headers: "Content-Type: application/json\nAllow: GET, OPTIONS".into(),
                        body: "{\"ok\":true}".into(),
                    },
                    "(simulated loopback response)".into(),
                ),
            };
            let (findings, logs) = run_active_checks(
                &[draft],
                &url,
                &host,
                &path,
                |_| true,
                move |_method, _url, _headers, _body| Ok(loopback.clone()),
            );
            ScriptTestOutcome {
                ok: true,
                summary: format!(
                    "Compiled & ran ActiveCheck dry run {label}: {} finding(s).",
                    findings.len()
                ),
                logs,
                findings,
                preview_items: Vec::new(),
            }
        }
        ScriptKind::TrafficFilter => {
            let (sample, label) = match exchange {
                Some(entry) => {
                    let mime = if entry.mime.is_empty() { "unknown" } else { entry.mime.as_str() };
                    let label = format!("#{} {} {} ({mime})", entry.id, entry.method, entry.path);
                    (entry.row.clone(), label)
                }
                None => (
                    EntryRow {
                        id: 1,
                        time: 0,
                        tool: "Proxy".into(),
                        method: "GET".into(),
                        host: "example.test".into(),
                        path: "/api/items".into(),
                        url: "https://example.test/api/items".into(),
                        status: "200 OK".into(),
                        length: 128,
                        mime: "application/json".into(),
                        protocol: "HTTP/1.1".into(),
                        ..Default::default()
                    },
                    "GET /api/items (application/json)".into(),
                ),
            };
            let matched = run_traffic_filters(&[draft], &sample, true);
            ScriptTestOutcome {
                ok: true,
                summary: format!(
                    "Compiled & ran TrafficFilter dry run on {label}: matched = {matched}."
                ),
                logs: Vec::new(),
                findings: Vec::new(),
                preview_items: Vec::new(),
            }
        }
        ScriptKind::InputGenerator => match run_input_generator_preview(&draft, 5) {
            Ok(items) => ScriptTestOutcome {
                ok: true,
                summary: format!("Compiled & generated {} preview item(s).", items.len()),
                logs: Vec::new(),
                findings: Vec::new(),
                preview_items: items,
            },
            Err(err) => ScriptTestOutcome {
                ok: false,
                summary: err,
                logs: Vec::new(),
                findings: Vec::new(),
                preview_items: Vec::new(),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_halts_infinite_loop_via_operation_limit() {
        let mut s = UserScript::template(10, ScriptKind::TrafficHook);
        s.enabled = true;
        s.source = "fn on_request(req) { loop {} req }".into();
        let (_h, _b, msgs) = run_request_hooks(
            &[s],
            "https://example.test/",
            true,
            "GET",
            "/",
            "Host: example.test",
            "",
        );
        assert!(
            msgs.iter().any(|m| m.to_ascii_lowercase().contains("operations") || m.contains("error")),
            "infinite loop must terminate with an operations-limit error: {msgs:?}"
        );
    }

    #[test]
    fn permissions_gate_request_modification_and_reporting_and_network() {
        // 1. TrafficHook without modify_traffic must leave headers untouched.
        let mut hook = UserScript::template(1, ScriptKind::TrafficHook);
        hook.enabled = true;
        hook.permissions.modify_traffic = false;
        let (h, _, _) = run_request_hooks(&[hook], "https://a.test/", true, "GET", "/", "Host: a.test", "");
        assert_eq!(header_get(&h, "X-ForgeProxy-Trace"), "");

        // 2. PassiveCheck without report_findings must emit zero findings.
        let mut passive = UserScript::template(2, ScriptKind::PassiveCheck);
        passive.enabled = true;
        passive.permissions.report_findings = false;
        let (findings, _) = run_passive_checks(&[passive], "a.test", "/api/v1", true, &[], "", true);
        assert!(findings.is_empty());

        // 3. ActiveCheck without network_send must not invoke send_fn.
        let mut active = UserScript::template(3, ScriptKind::ActiveCheck);
        active.enabled = true;
        active.permissions.network_send = false;
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cb = Arc::clone(&called);
        let (findings, _) = run_active_checks(
            &[active],
            "https://a.test/api",
            "a.test",
            "/api",
            |_| true,
            move |_, _, _, _| {
                called_cb.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(ActiveResponse { status: 200, headers: "Allow: GET".into(), body: String::new() })
            },
        );
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst), "send_fn must not run without network_send");
        assert!(findings.is_empty());
    }

    #[test]
    fn active_check_enforces_scope_and_network_permission() {
        let mut active = UserScript::template(4, ScriptKind::ActiveCheck);
        active.enabled = true;
        active.permissions.network_send = true;
        active.source = r#"
            fn check_active(target) {
                let blocked = send_request("GET", "https://outside.test/x", "", "");
                if !blocked.ok {
                    log(blocked.error);
                }
                let allowed = send_request("OPTIONS", target.url, "", "");
                if allowed.ok && header_get(allowed.headers, "Allow") == "GET, OPTIONS" {
                    report_cwe(200, "Custom OPTIONS check", "Info", "Certain", "Found Allow header");
                }
            }
        "#
        .into();

        let (findings, logs) = run_active_checks(
            &[active],
            "https://inside.test/api",
            "inside.test",
            "/api",
            |u| u.starts_with("https://inside.test"),
            |_m, _u, _h, _b| {
                Ok(ActiveResponse {
                    status: 200,
                    headers: "Allow: GET, OPTIONS".into(),
                    body: String::new(),
                })
            },
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 200);
        assert_eq!(findings[0].name, "Custom OPTIONS check");
        assert!(logs.iter().any(|l| l.contains("out of scope")), "out-of-scope request must be blocked: {logs:?}");
    }

    #[test]
    fn script_report_and_report_cwe_preserve_critical_severity() {
        let mut passive = UserScript::template(5, ScriptKind::PassiveCheck);
        passive.enabled = true;
        passive.permissions.report_findings = true;
        passive.source = r#"
            fn check_passive(exchange) {
                report("Critical leak", "critical", "Certain", "Found critical secret");
                report_cwe(89, "Critical SQLi", "CRITICAL", "Firm", "Found SQLi");
            }
        "#
        .into();

        let (findings, _) = run_passive_checks(
            &[passive],
            "inside.test",
            "/api",
            true,
            &[],
            "",
            true,
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[1].severity, Severity::Critical);
    }

    #[test]
    fn all_five_starter_templates_work_end_to_end() {
        for (idx, kind) in ScriptKind::ALL.iter().enumerate() {
            let mut s = UserScript::template((idx + 1) as u64, *kind);
            if *kind == ScriptKind::ActiveCheck {
                s.permissions.network_send = true;
            }
            let outcome = test_script_dry_run(&s);
            assert!(outcome.ok, "template {:?} failed dry run: {}", kind, outcome.summary);
        }
    }

    #[test]
    fn traffic_hook_sanitizes_headers_and_helpers_work() {
        let mut s = UserScript::template(20, ScriptKind::TrafficHook);
        s.enabled = true;
        s.source = r#"
            fn on_request(req) {
                let parsed = json_parse(req.body);
                let token = base64_encode(parsed.user);
                req.headers = header_set(req.headers, "X-User-B64", token);
                req.headers = header_set(req.headers, "X-Sha", sha256("abc").sub_string(0, 8));
                req
            }
        "#
        .into();

        let (h, _b, msgs) = run_request_hooks(
            &[s],
            "https://example.test/api",
            true,
            "POST",
            "/api",
            "Host: example.test",
            "{\"user\":\"alice\"}",
        );
        assert!(msgs.is_empty(), "unexpected errors: {msgs:?}");
        assert_eq!(header_get(&h, "X-User-B64"), "YWxpY2U=");
        assert_eq!(header_get(&h, "X-Sha"), "ba7816bf");
    }

    #[test]
    fn input_generator_evaluates_lazily_by_index() {
        let mut s = UserScript::template(30, ScriptKind::InputGenerator);
        s.enabled = true;
        assert_eq!(run_input_generator_item(&s, 0, 1000).unwrap(), Some("vec-0001".into()));
        assert_eq!(run_input_generator_item(&s, 41, 1000).unwrap(), Some("vec-0042".into()));
        assert_eq!(run_input_generator_item(&s, 1000, 1000).unwrap(), None);
    }

    #[test]
    fn traffic_filter_matches_and_rejects_rows() {
        let mut s = UserScript::template(40, ScriptKind::TrafficFilter);
        s.enabled = true;
        s.in_scope_only = false;

        let api_json = EntryRow {
            path: "/api/users".into(),
            mime: "application/json".into(),
            ..Default::default()
        };
        let html_home = EntryRow {
            path: "/index.html".into(),
            mime: "text/html".into(),
            ..Default::default()
        };
        assert!(run_traffic_filters(&[s.clone()], &api_json, true));
        assert!(!run_traffic_filters(&[s], &html_home, true));
    }

    #[test]
    fn blank_scripts_are_minimal_valid_skeletons_for_every_kind() {
        for (idx, kind) in ScriptKind::ALL.iter().enumerate() {
            let blank = UserScript::blank((idx + 1) as u64, *kind);
            let example = UserScript::template((idx + 100) as u64, *kind);

            assert_eq!(blank.kind, *kind);
            assert!(!blank.enabled);
            assert_eq!(blank.permissions, ScriptPermissions::for_kind(*kind));
            assert!(blank.description.is_empty(), "blank script should not carry example prose");
            assert!(
                blank.source.lines().count() <= 6,
                "blank skeleton for {:?} should be minimal, got:\n{}",
                kind,
                blank.source
            );
            assert_ne!(blank.source, example.source, "blank skeleton must differ from example for {:?}", kind);

            let outcome = test_script_dry_run(&blank);
            assert!(outcome.ok, "blank {:?} failed dry run: {}", kind, outcome.summary);
        }
    }

    #[test]
    fn dry_run_against_captured_exchange_uses_real_entry_data() {
        use crate::http::{HttpEntry, Message};

        let make_entry = |id: usize, host: &str, path: &str, mime: &str, resp_headers: &str, resp_body: &str| HttpEntry {
            row: EntryRow {
                id,
                tool: "Proxy".into(),
                method: "POST".into(),
                host: host.into(),
                path: path.into(),
                url: format!("https://{host}{path}"),
                status: "200 OK".into(),
                length: resp_body.len(),
                mime: mime.into(),
                protocol: "HTTP/1.1".into(),
                ..Default::default()
            },
            request: Message::from(format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Origin: captured\r\n\r\n{{\"id\":7}}"
            )),
            response: Message::from(format!("HTTP/1.1 200 OK\r\n{resp_headers}\r\n\r\n{resp_body}")),
        };

        // 1. TrafficHook sees captured request headers/body.
        let hook = UserScript::template(1, ScriptKind::TrafficHook);
        let entry = make_entry(42, "shop.test", "/api/orders", "application/json", "Content-Type: application/json", "{\"ok\":true}");
        let hook_out = test_script_dry_run_with_exchange(&hook, Some(&entry));
        assert!(hook_out.ok, "{}", hook_out.summary);
        assert!(hook_out.summary.contains("#42"), "summary should cite exchange id: {}", hook_out.summary);
        assert!(
            hook_out.preview_items.iter().any(|p| p.contains("X-Origin: captured") && p.contains("X-Body-SHA256:")),
            "hook dry run should preserve captured headers and add SHA-256 digest header: {:?}",
            hook_out.preview_items
        );

        // 2. PassiveCheck flags missing no-store on captured API exchange, but stays quiet when present.
        let passive = UserScript::template(2, ScriptKind::PassiveCheck);
        let missing_cc = test_script_dry_run_with_exchange(&passive, Some(&entry));
        assert!(missing_cc.ok);
        assert_eq!(missing_cc.findings.len(), 1);
        assert_eq!(missing_cc.findings[0].host, "shop.test");
        assert_eq!(missing_cc.findings[0].path, "/api/orders");

        let safe_entry = make_entry(
            43,
            "shop.test",
            "/api/orders",
            "application/json",
            "Content-Type: application/json\r\nCache-Control: no-store",
            "{\"ok\":true}",
        );
        let with_cc = test_script_dry_run_with_exchange(&passive, Some(&safe_entry));
        assert!(with_cc.ok);
        assert!(with_cc.findings.is_empty(), "no-store response should not trigger finding");

        // 3. ActiveCheck loopback uses recorded response headers.
        let mut active = UserScript::template(3, ScriptKind::ActiveCheck);
        active.permissions.network_send = true;
        let allow_entry = make_entry(44, "shop.test", "/api/orders", "application/json", "Allow: GET, POST", "");
        let active_out = test_script_dry_run_with_exchange(&active, Some(&allow_entry));
        assert!(active_out.ok);
        assert_eq!(active_out.findings.len(), 1);
        assert!(active_out.findings[0].detail.contains("GET, POST"));

        // 4. TrafficFilter evaluates against the captured row.
        let filter = UserScript::template(4, ScriptKind::TrafficFilter);
        let html_entry = make_entry(45, "shop.test", "/home", "text/html", "Content-Type: text/html", "<h1>Hi</h1>");
        let matched_out = test_script_dry_run_with_exchange(&filter, Some(&entry));
        let rejected_out = test_script_dry_run_with_exchange(&filter, Some(&html_entry));
        assert!(matched_out.summary.contains("matched = true"), "{}", matched_out.summary);
        assert!(rejected_out.summary.contains("matched = false"), "{}", rejected_out.summary);
    }

    #[test]
    fn rhai_export_and_import_round_trip_preserves_kind_and_enforces_safe_defaults() {
        for (idx, kind) in ScriptKind::ALL.iter().enumerate() {
            let mut original = UserScript::template((idx + 1) as u64, *kind);
            original.enabled = true;
            original.permissions = ScriptPermissions {
                read_traffic: true,
                modify_traffic: true,
                report_findings: true,
                network_send: true,
            };

            let exported = export_rhai_source(&original);
            assert!(exported.starts_with("// @kind "), "exported source should begin with metadata header:\n{exported}");

            let imported = import_rhai_source(99, "imported".into(), "from test".into(), &exported);
            assert_eq!(imported.script.kind, *kind, "kind must round-trip for {:?}", kind);
            assert!(!imported.script.enabled, "imported script must start disabled");
            assert_eq!(
                imported.script.permissions,
                ScriptPermissions::default(),
                "imported script must keep safe read-only default permissions"
            );
            assert!(imported.script.in_scope_only, "imported script must default to in_scope_only");
            assert_eq!(imported.requested_permissions, Some(original.permissions));
            assert_eq!(imported.script.source.trim(), original.source.trim());

            // Re-exporting the imported script must not duplicate @kind headers.
            let reexported = export_rhai_source(&imported.script);
            assert_eq!(reexported.matches("// @kind ").count(), 1, "re-export must not duplicate @kind header");
        }
    }

    #[test]
    fn detect_script_kind_infers_kind_from_entry_point_without_headers() {
        let cases = [
            ("fn on_request(req) { req }", Some(ScriptKind::TrafficHook)),
            ("fn on_response(resp) { resp }", Some(ScriptKind::TrafficHook)),
            ("fn check_passive(exchange) {}", Some(ScriptKind::PassiveCheck)),
            ("fn check_active(target) {}", Some(ScriptKind::ActiveCheck)),
            ("fn matches(row) { true }", Some(ScriptKind::TrafficFilter)),
            ("fn item_at(index) { index.to_string() }", Some(ScriptKind::InputGenerator)),
            ("fn generate(count) { [] }", Some(ScriptKind::InputGenerator)),
            ("// syntax error draft\nfn check_passive(exchange) { let = ; }", Some(ScriptKind::PassiveCheck)),
            ("fn helper(x) { x + 1 }", None),
        ];
        for (src, expected) in cases {
            assert_eq!(detect_script_kind(src), expected, "source: {src}");
        }
    }

    #[test]
    fn every_builtin_example_compiles_and_passes_dry_run_for_all_kinds() {
        for kind in ScriptKind::ALL {
            let examples: Vec<&ScriptExample> = ScriptExample::for_kind(kind).collect();
            assert!(
                examples.len() >= 2,
                "expected at least 2 built-in examples for {:?}, found {}",
                kind,
                examples.len()
            );
            for (idx, ex) in examples.iter().enumerate() {
                assert_eq!(ex.kind, kind);
                assert!(!ex.name.trim().is_empty());
                assert!(!ex.description.trim().is_empty());
                assert_eq!(
                    detect_script_kind(ex.source),
                    Some(kind),
                    "example '{}' should auto-detect as {:?}",
                    ex.name,
                    kind
                );

                let mut script = UserScript::from_example((idx + 1) as u64, ex);
                if kind == ScriptKind::ActiveCheck {
                    script.permissions.network_send = true;
                }
                let outcome = test_script_dry_run(&script);
                assert!(
                    outcome.ok,
                    "example '{}' ({:?}) failed dry run: {}",
                    ex.name,
                    kind,
                    outcome.summary
                );
                assert!(
                    !outcome.logs.iter().any(|l| l.contains("error:")),
                    "example '{}' ({:?}) logged runtime error: {:?}",
                    ex.name,
                    kind,
                    outcome.logs
                );
            }
        }
    }

    #[test]
    fn report_finding_map_populates_rich_fields_and_warns_once_at_cap() {
        let active_script = UserScript {
            id: 901,
            name: "Rich Active".into(),
            description: String::new(),
            kind: ScriptKind::ActiveCheck,
            enabled: true,
            in_scope_only: false,
            permissions: ScriptPermissions {
                read_traffic: true,
                report_findings: true,
                network_send: true,
                ..Default::default()
            },
            source: r#"
                fn check_active(target) {
                    let r = send_request("POST", target.url, "X-Test: 1", "probe=payloadX");
                    report_finding(#{
                        name: "Custom SSRF",
                        cwe: "CWE-918",
                        severity: "critical",
                        confidence: "certain",
                        scheme: "https",
                        method: "post",
                        point: "body field \"probe\"",
                        payload: "payloadX",
                        remediation: "Validate target URLs against an allowlist.",
                        detail: "Server fetched internal metadata.",
                        request: "POST /proxy HTTP/1.1\nHost: api.test\n\nprobe=payloadX",
                        response: "HTTP/1.1 200 OK\n\npayloadX"
                    });
                    report("Legacy Check", "low", "tentative", "backward-compat");
                }
            "#
            .into(),
        };
        let (found, msgs) = run_active_checks(
            &[active_script],
            "https://api.test/proxy",
            "api.test",
            "/proxy",
            |_| true,
            |_, _, _, _| {
                Ok(ActiveResponse {
                    status: 200,
                    headers: String::new(),
                    body: "payloadX".into(),
                })
            },
        );
        assert!(msgs.is_empty(), "unexpected msgs: {msgs:?}");
        assert_eq!(found.len(), 2);
        let rich = &found[0];
        assert_eq!(rich.name, "Custom SSRF");
        assert_eq!(rich.cwe, 918);
        assert_eq!(rich.severity, Severity::Critical);
        assert_eq!(rich.original_severity, Some(Severity::Critical));
        assert_eq!(rich.confidence, Confidence::Certain);
        assert_eq!(rich.scheme, "https");
        assert_eq!(rich.method, "POST");
        assert_eq!(rich.host, "api.test");
        assert_eq!(rich.path, "/proxy");
        assert_eq!(rich.point, "body field \"probe\"");
        assert_eq!(rich.payload, "payloadX");
        assert_eq!(rich.remediation, "Validate target URLs against an allowlist.");
        assert_eq!(rich.detail, "Server fetched internal metadata.");
        assert!(!rich.req_highlights.is_empty());
        assert!(!rich.resp_highlights.is_empty());
        assert_eq!(found[1].name, "Legacy Check");
        assert_eq!(found[1].severity, Severity::Low);

        // Exceeding MAX_SCRIPT_FINDINGS (32) drops extras and emits exactly one warning
        let flood_script = UserScript {
            id: 902,
            name: "Flood".into(),
            description: String::new(),
            kind: ScriptKind::PassiveCheck,
            enabled: true,
            in_scope_only: false,
            permissions: ScriptPermissions {
                read_traffic: true,
                report_findings: true,
                ..Default::default()
            },
            source: r#"
                fn check_passive(ex) {
                    for i in 0..40 {
                        report_finding(#{
                            name: "Finding #" + i,
                            cwe: 200,
                            severity: "info"
                        });
                    }
                }
            "#
            .into(),
        };
        let (capped, msgs) = run_passive_checks(&[flood_script], "api.test", "/", true, &[], "", true);
        assert_eq!(capped.len(), MAX_SCRIPT_FINDINGS);
        let cap_msgs: Vec<&String> = msgs
            .iter()
            .filter(|m| m.contains("Finding limit reached (32)"))
            .collect();
        assert_eq!(cap_msgs.len(), 1, "expected exactly one cap warning: {msgs:?}");
    }
}
