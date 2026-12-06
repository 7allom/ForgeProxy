//! Embedded sandboxed scripting engine built on Rhai.
//!
//! Scripts run strictly in-memory with hard resource caps (operation count, call depth,
//! expression depth, string/array/map sizes) and no filesystem, environment, or process
//! access. Every privileged capability is gated behind explicit least-privilege
//! [`ScriptPermissions`] flags on each [`UserScript`].

use crate::http::EntryRow;
use crate::findings::{Confidence, Finding, Severity, NO_CWE};
use md5::Md5;
use rhai::{Dynamic, Engine, Map, Scope, AST};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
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

impl UserScript {
    /// Create a starter template for `kind` with benign, immediately runnable Rhai code.
    pub fn template(id: u64, kind: ScriptKind) -> Self {
        let (name, description, source) = match kind {
            ScriptKind::TrafficHook => (
                "Add trace header",
                "Adds an X-ForgeProxy-Trace header to in-scope requests and logs non-2xx responses.",
                r#"// Return the updated request map with modified `headers` or `body`.
fn on_request(req) {
    req.headers = header_set(req.headers, "X-ForgeProxy-Trace", "1");
    req
}

// Optional response hook: inspect or modify `headers` and `body`.
fn on_response(resp) {
    if !resp.status.starts_with("2") {
        log(`Non-2xx response (${resp.status}) for ${resp.url}`);
    }
    resp
}
"#,
            ),
            ScriptKind::PassiveCheck => (
                "Check Cache-Control header",
                "Flags API responses missing a no-store Cache-Control directive.",
                r#"// Inspect `exchange.host`, `exchange.path`, `exchange.url`, `exchange.headers`, `exchange.body`.
fn check_passive(exchange) {
    if exchange.path.starts_with("/api/") {
        let cc = header_get(exchange.headers, "Cache-Control").to_lower();
        if !cc.contains("no-store") {
            report(
                "API response without Cache-Control: no-store",
                "Low",
                "Firm",
                `Response for ${exchange.path} had Cache-Control: "${cc}"`
            );
        }
    }
}
"#,
            ),
            ScriptKind::ActiveCheck => (
                "Probe OPTIONS method",
                "Checks whether an in-scope endpoint advertises an Allow header on OPTIONS.",
                r#"// Enable the "Send network requests" permission before running live active probes.
fn check_active(target) {
    let resp = send_request("OPTIONS", target.url, "", "");
    if resp.ok {
        let allow = header_get(resp.headers, "Allow");
        if allow.len() > 0 {
            report(
                "HTTP methods advertised via OPTIONS",
                "Info",
                "Certain",
                `OPTIONS ${target.url} returned Allow: ${allow}`
            );
        }
    }
}
"#,
            ),
            ScriptKind::TrafficFilter => (
                "API JSON responses",
                "Shows only HTTP rows targeting /api/ paths with JSON content.",
                r#"// Return true to keep `row` in HTTP History / Logger, false to hide it.
fn matches(row) {
    row.path.starts_with("/api/") && row.mime.to_lower().contains("json")
}
"#,
            ),
            ScriptKind::InputGenerator => (
                "Indexed test vectors",
                "Generates lazy indexed test vectors (`vec-0001`, `vec-0002`, ...) for Intruder.",
                r#"// Called lazily for each index 0..count so large input iteration sets use minimal RAM.
fn item_at(index) {
    let n = (index + 1).to_string();
    while n.len() < 4 {
        n = "0" + n;
    }
    "vec-" + n
}
"#,
            ),
        };
        UserScript {
            id,
            name: name.into(),
            enabled: false,
            kind,
            permissions: ScriptPermissions::for_kind(kind),
            in_scope_only: true,
            description: description.into(),
            source: source.into(),
        }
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

fn register_report_fns(
    engine: &mut Engine,
    findings: Arc<Mutex<Vec<Finding>>>,
    host: String,
    path: String,
    allow_report: bool,
) {
    let f1 = Arc::clone(&findings);
    let h1 = host.clone();
    let p1 = path.clone();
    engine.register_fn("report", move |name: &str, severity: &str, confidence: &str, detail: &str| {
        if !allow_report || name.trim().is_empty() {
            return;
        }
        let mut guard = f1.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 32 {
            return;
        }
        guard.push(Finding {
            cwe: NO_CWE,
            name: name.trim().to_string(),
            severity: Severity::from_name(severity),
            confidence: Confidence::from_name(confidence),
            host: h1.clone(),
            path: p1.clone(),
            detail: detail.to_string(),
            ..Default::default()
        });
    });

    let f2 = findings;
    engine.register_fn(
        "report_cwe",
        move |cwe: i64, name: &str, severity: &str, confidence: &str, detail: &str| {
            if !allow_report || name.trim().is_empty() {
                return;
            }
            let mut guard = f2.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= 32 {
                return;
            }
            guard.push(Finding {
                cwe: u32::try_from(cwe.max(0)).unwrap_or(NO_CWE),
                name: name.trim().to_string(),
                severity: Severity::from_name(severity),
                confidence: Confidence::from_name(confidence),
                host: host.clone(),
                path: path.clone(),
                detail: detail.to_string(),
                ..Default::default()
            });
        },
    );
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
        register_report_fns(&mut engine, Arc::clone(&findings), host.to_string(), path.to_string(), true);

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
    let mut all_findings = Vec::new();
    let mut messages = Vec::new();
    if scripts.is_empty() {
        return (all_findings, messages);
    }

    let in_scope_arc: Arc<S> = Arc::new(in_scope_fn);
    let send_arc: Arc<F> = Arc::new(send_fn);
    let base_in_scope = in_scope_arc(base_url);

    for script in scripts {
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
        register_report_fns(&mut engine, Arc::clone(&findings), host.to_string(), path.to_string(), true);

        let allow_net = script.permissions.network_send;
        let sent_count = Arc::new(Mutex::new(0usize));
        let in_scope_cb = Arc::clone(&in_scope_arc);
        let send_cb = Arc::clone(&send_arc);
        engine.register_fn("send_request", move |method: &str, url: &str, headers_text: &str, body: &str| -> Map {
            let mut out = Map::new();
            out.insert("ok".into(), Dynamic::from(false));
            out.insert("status".into(), Dynamic::from(0_i64));
            out.insert("headers".into(), Dynamic::from(String::new()));
            out.insert("body".into(), Dynamic::from(String::new()));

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

/// Compile and execute `script` against a safe synthetic sample so the Script Manager can verify
/// syntax, runtime behavior, permissions, and output immediately without sending live traffic.
pub fn test_script_dry_run(script: &UserScript) -> ScriptTestOutcome {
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
            let (req_h, req_b, mut logs) = run_request_hooks(
                &[draft.clone()],
                "https://example.test/api/items",
                true,
                "GET",
                "/api/items",
                "Host: example.test\nAccept: application/json",
                "",
            );
            let (resp_h, _resp_b, resp_logs) = run_response_hooks(
                &[draft],
                "https://example.test/api/items",
                true,
                "200 OK",
                "Content-Type: application/json",
                "{\"ok\":true}",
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
                summary: "Compiled & ran TrafficHook dry run against synthetic exchange.".into(),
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
            let headers = vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "public, max-age=60".into()),
            ];
            let (findings, logs) = run_passive_checks(
                &[draft],
                "example.test",
                "/api/items",
                true,
                &headers,
                "{\"items\":[]}",
                true,
            );
            ScriptTestOutcome {
                ok: true,
                summary: format!("Compiled & ran PassiveCheck dry run: {} finding(s).", findings.len()),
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
            let (findings, logs) = run_active_checks(
                &[draft],
                "https://example.test/api/items",
                "example.test",
                "/api/items",
                |_| true,
                |_method, _url, _headers, _body| {
                    Ok(ActiveResponse {
                        status: 200,
                        headers: "Content-Type: application/json\nAllow: GET, OPTIONS".into(),
                        body: "{\"ok\":true}".into(),
                    })
                },
            );
            ScriptTestOutcome {
                ok: true,
                summary: format!(
                    "Compiled & ran ActiveCheck dry run (simulated loopback response): {} finding(s).",
                    findings.len()
                ),
                logs,
                findings,
                preview_items: Vec::new(),
            }
        }
        ScriptKind::TrafficFilter => {
            let sample = EntryRow {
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
            };
            let matched = run_traffic_filters(&[draft], &sample, true);
            ScriptTestOutcome {
                ok: true,
                summary: format!(
                    "Compiled & ran TrafficFilter dry run on GET /api/items (application/json): matched = {matched}."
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
}
