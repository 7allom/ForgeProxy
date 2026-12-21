//! API specification and traffic importers: OpenAPI 3.x / Swagger 2.0, Postman Collections
//! (v2.0 / v2.1), HAR 1.2 archives, and GraphQL introspection schemas.
//!
//! Each importer produces [`ImportedRequest`] entries (carrying a [`BaseRequest`] ready to seed
//! the Scanner, Repeater, or Site Map, plus optional captured response metadata for HAR files).

use crate::insertion::BaseRequest;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Supported API and traffic import formats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImportFormat {
    #[default]
    Auto,
    OpenApi,
    Postman,
    Har,
    GraphQlSchema,
}

impl ImportFormat {
    pub fn label(self) -> &'static str {
        match self {
            ImportFormat::Auto => "Auto-detect",
            ImportFormat::OpenApi => "OpenAPI / Swagger",
            ImportFormat::Postman => "Postman Collection",
            ImportFormat::Har => "HAR Archive",
            ImportFormat::GraphQlSchema => "GraphQL Schema",
        }
    }
}

/// One imported endpoint or recorded exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedRequest {
    pub name: String,
    pub base: BaseRequest,
    /// Optional response status line (populated for HAR imports).
    pub response_status: Option<String>,
    /// Optional raw response text (populated for HAR imports).
    pub response_raw: Option<String>,
    /// Optional response MIME type (populated for HAR imports).
    pub response_mime: Option<String>,
}

/// Result of importing a document.
#[derive(Clone, Debug)]
pub struct ImportOutcome {
    pub format: ImportFormat,
    pub requests: Vec<ImportedRequest>,
}

/// Detect which supported JSON format `doc` represents.
pub fn detect_format(doc: &Value) -> Result<ImportFormat, String> {
    let Some(obj) = doc.as_object() else {
        return Err("Imported file must be a JSON object".into());
    };
    if obj.contains_key("openapi") || obj.contains_key("swagger") {
        return Ok(ImportFormat::OpenApi);
    }
    if obj.get("log").and_then(|l| l.get("entries")).is_some_and(Value::is_array) {
        return Ok(ImportFormat::Har);
    }
    if obj.contains_key("item") && obj.contains_key("info") {
        return Ok(ImportFormat::Postman);
    }
    if doc.pointer("/data/__schema/types").is_some()
        || doc.pointer("/__schema/types").is_some()
        || (obj.contains_key("types") && obj.contains_key("queryType"))
    {
        return Ok(ImportFormat::GraphQlSchema);
    }
    Err("Unrecognised JSON format: expected OpenAPI/Swagger, Postman v2, HAR 1.2, or GraphQL introspection schema".into())
}

fn import_value(
    doc: &Value,
    format: ImportFormat,
    base_url_override: Option<&str>,
) -> Result<ImportOutcome, String> {
    let detected = match format {
        ImportFormat::Auto => detect_format(doc)?,
        explicit => explicit,
    };
    let requests = match detected {
        ImportFormat::OpenApi => import_openapi(doc, base_url_override)?,
        ImportFormat::Postman => import_postman(doc, base_url_override)?,
        ImportFormat::Har => import_har(doc)?,
        ImportFormat::GraphQlSchema => import_graphql_schema(doc, base_url_override)?,
        ImportFormat::Auto => unreachable!(),
    };
    Ok(ImportOutcome { format: detected, requests })
}

/// Parse JSON text into [`ImportOutcome`] using `format` (or auto-detecting when `Auto`).
/// `base_url_override` supplies the target origin/endpoint when the document does not specify one
/// (always recommended for GraphQL schemas and relative OpenAPI server URLs).
pub fn import_json(
    text: &str,
    format: ImportFormat,
    base_url_override: Option<&str>,
) -> Result<ImportOutcome, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("Invalid JSON: {e}"))?;
    import_value(&doc, format, base_url_override)
}

/// Parse YAML text into [`ImportOutcome`] using `format` (or auto-detecting when `Auto`).
pub fn import_yaml(
    text: &str,
    format: ImportFormat,
    base_url_override: Option<&str>,
) -> Result<ImportOutcome, String> {
    let doc: Value = crate::yaml::parse_yaml(text).map_err(|e| format!("Invalid YAML: {e}"))?;
    import_value(&doc, format, base_url_override)
}

/// Parse JSON or YAML text into [`ImportOutcome`] using `format` (or auto-detecting when `Auto`).
pub fn import_text(
    text: &str,
    format: ImportFormat,
    base_url_override: Option<&str>,
) -> Result<ImportOutcome, String> {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        import_json(text, format, base_url_override)
    } else {
        import_yaml(text, format, base_url_override)
    }
}

/// Read a file from disk (JSON or YAML) and import it.
pub fn import_file(
    path: &std::path::Path,
    format: ImportFormat,
    base_url_override: Option<&str>,
) -> Result<ImportOutcome, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Couldn't stat {}: {e}", path.display()))?;
    const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err(format!("Import file exceeds 64 MiB limit ({} bytes)", meta.len()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
    let is_yaml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
    if is_yaml {
        import_yaml(&text, format, base_url_override)
    } else {
        import_text(&text, format, base_url_override)
    }
}

// ---- OpenAPI 3.x / Swagger 2.0 --------------------------------------------

fn resolve_ref<'a>(doc: &'a Value, node: &'a Value) -> &'a Value {
    let Some(ref_str) = node.get("$ref").and_then(Value::as_str) else {
        return node;
    };
    let Some(pointer) = ref_str.strip_prefix('#') else {
        return node;
    };
    doc.pointer(pointer).unwrap_or(node)
}

fn openapi_base_url(doc: &Value, base_override: Option<&str>) -> Result<String, String> {
    if let Some(ov) = base_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ov.trim_end_matches('/').to_string());
    }
    // OpenAPI 3.x `servers`
    if let Some(first) = doc.get("servers").and_then(Value::as_array).and_then(|a| a.first()) {
        if let Some(raw_url) = first.get("url").and_then(Value::as_str) {
            let mut url = raw_url.to_string();
            if let Some(vars) = first.get("variables").and_then(Value::as_object) {
                for (k, v) in vars {
                    if let Some(def) = v.get("default").and_then(Value::as_str) {
                        url = url.replace(&format!("{{{k}}}"), def);
                    }
                }
            }
            if url.starts_with("http://") || url.starts_with("https://") {
                return Ok(url.trim_end_matches('/').to_string());
            }
        }
    }
    // Swagger 2.0 `schemes` + `host` + `basePath`
    if let Some(host) = doc.get("host").and_then(Value::as_str).filter(|h| !h.is_empty()) {
        let scheme = doc
            .get("schemes")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("https");
        let base_path = doc.get("basePath").and_then(Value::as_str).unwrap_or("");
        let clean_bp = if base_path == "/" { "" } else { base_path.trim_end_matches('/') };
        return Ok(format!("{scheme}://{host}{clean_bp}"));
    }
    Err("OpenAPI/Swagger spec has no absolute server URL; supply a base URL".into())
}

fn sample_for_schema(doc: &Value, schema: &Value, depth: usize, seen_refs: &mut HashSet<String>) -> Value {
    if depth > 4 {
        return Value::String("sample".into());
    }
    let resolved = if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        if !seen_refs.insert(r.to_string()) {
            return Value::Object(serde_json::Map::new());
        }
        let target = resolve_ref(doc, schema);
        let val = sample_for_schema(doc, target, depth + 1, seen_refs);
        seen_refs.remove(r);
        return val;
    } else {
        schema
    };

    if let Some(ex) = resolved.get("example").or_else(|| resolved.get("default")) {
        if !ex.is_null() {
            return ex.clone();
        }
    }
    if let Some(first_enum) = resolved.get("enum").and_then(Value::as_array).and_then(|a| a.first()) {
        return first_enum.clone();
    }
    if let Some(all_of) = resolved.get("allOf").and_then(Value::as_array) {
        let mut merged = serde_json::Map::new();
        for sub in all_of {
            if let Value::Object(m) = sample_for_schema(doc, sub, depth + 1, seen_refs) {
                for (k, v) in m {
                    merged.insert(k, v);
                }
            }
        }
        if !merged.is_empty() {
            return Value::Object(merged);
        }
    }
    if let Some(first_sub) = resolved
        .get("oneOf")
        .or_else(|| resolved.get("anyOf"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        return sample_for_schema(doc, first_sub, depth + 1, seen_refs);
    }

    let kind = resolved.get("type").and_then(Value::as_str).unwrap_or_else(|| {
        if resolved.get("properties").is_some() {
            "object"
        } else if resolved.get("items").is_some() {
            "array"
        } else {
            "string"
        }
    });
    match kind {
        "integer" => Value::Number(1.into()),
        "number" => serde_json::json!(1.5),
        "boolean" => Value::Bool(true),
        "array" => {
            let item = resolved
                .get("items")
                .map(|it| sample_for_schema(doc, it, depth + 1, seen_refs))
                .unwrap_or_else(|| Value::String("sample".into()));
            Value::Array(vec![item])
        }
        "object" => {
            let mut map = serde_json::Map::new();
            if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
                for (k, v) in props {
                    map.insert(k.clone(), sample_for_schema(doc, v, depth + 1, seen_refs));
                }
            }
            Value::Object(map)
        }
        _ => match resolved.get("format").and_then(Value::as_str) {
            Some("email") => Value::String("user@example.test".into()),
            Some("uuid") => Value::String("00000000-0000-4000-8000-000000000001".into()),
            Some("date") => Value::String("2026-01-01".into()),
            Some("date-time") => Value::String("2026-01-01T00:00:00Z".into()),
            Some("uri" | "url") => Value::String("https://example.test/item".into()),
            _ => Value::String("sample".into()),
        },
    }
}

fn scalar_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

fn import_openapi(doc: &Value, base_override: Option<&str>) -> Result<Vec<ImportedRequest>, String> {
    let base = openapi_base_url(doc, base_override)?;
    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Err("OpenAPI/Swagger document has no `paths` object".into());
    };
    const METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];
    let mut out = Vec::new();

    for (raw_path, item) in paths {
        let item = resolve_ref(doc, item);
        let Some(item_obj) = item.as_object() else { continue };
        let path_params: Vec<&Value> = item_obj
            .get("parameters")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|p| resolve_ref(doc, p)).collect())
            .unwrap_or_default();

        for method in METHODS {
            let Some(op) = item_obj.get(method).and_then(Value::as_object) else { continue };
            let mut merged_params: Vec<&Value> = path_params.clone();
            if let Some(op_params) = op.get("parameters").and_then(Value::as_array) {
                for p in op_params {
                    let p = resolve_ref(doc, p);
                    let pname = p.get("name").and_then(Value::as_str);
                    let pin = p.get("in").and_then(Value::as_str);
                    merged_params.retain(|existing| {
                        !(existing.get("name").and_then(Value::as_str) == pname
                            && existing.get("in").and_then(Value::as_str) == pin)
                    });
                    merged_params.push(p);
                }
            }

            let mut path = raw_path.clone();
            let mut query_pairs: Vec<(String, String)> = Vec::new();
            let mut headers: Vec<(String, String)> = Vec::new();
            let mut cookies: Vec<String> = Vec::new();
            let mut form_pairs: Vec<(String, String)> = Vec::new();
            let mut body = String::new();
            let mut content_type: Option<String> = None;

            for p in merged_params {
                let Some(name) = p.get("name").and_then(Value::as_str) else { continue };
                let loc = p.get("in").and_then(Value::as_str).unwrap_or("query");
                let schema = p.get("schema").unwrap_or(p);
                let mut seen = HashSet::new();
                let sample_val = p
                    .get("example")
                    .or_else(|| p.get("default"))
                    .cloned()
                    .unwrap_or_else(|| sample_for_schema(doc, schema, 0, &mut seen));
                match loc {
                    "path" => {
                        let enc = crate::codec::url_encode(&scalar_string(&sample_val), false);
                        path = path.replace(&format!("{{{name}}}"), &enc);
                    }
                    "query" => query_pairs.push((name.to_string(), scalar_string(&sample_val))),
                    "header" => headers.push((name.to_string(), scalar_string(&sample_val))),
                    "cookie" => cookies.push(format!("{name}={}", scalar_string(&sample_val))),
                    "formData" => form_pairs.push((name.to_string(), scalar_string(&sample_val))),
                    "body" => {
                        let mut seen_b = HashSet::new();
                        let v = sample_for_schema(doc, schema, 0, &mut seen_b);
                        body = serde_json::to_string(&v).unwrap_or_default();
                        content_type = Some("application/json".into());
                    }
                    _ => {}
                }
            }

            // OpenAPI 3.x requestBody
            if body.is_empty() {
                if let Some(rb) = op.get("requestBody").map(|r| resolve_ref(doc, r)) {
                    if let Some(content) = rb.get("content").and_then(Value::as_object) {
                        let pick = content
                            .get_key_value("application/json")
                            .or_else(|| content.get_key_value("application/x-www-form-urlencoded"))
                            .or_else(|| content.iter().next());
                        if let Some((ct, media)) = pick {
                            content_type = Some(ct.clone());
                            let mut seen_b = HashSet::new();
                            let sample = media
                                .get("example")
                                .cloned()
                                .or_else(|| media.get("schema").map(|s| sample_for_schema(doc, s, 0, &mut seen_b)));
                            if let Some(v) = sample {
                                if ct.contains("x-www-form-urlencoded") {
                                    if let Value::Object(map) = v {
                                        for (k, val) in map {
                                            form_pairs.push((k, scalar_string(&val)));
                                        }
                                    }
                                } else {
                                    body = serde_json::to_string(&v).unwrap_or_default();
                                }
                            }
                        }
                    }
                }
            }

            if !form_pairs.is_empty() && body.is_empty() {
                body = form_pairs
                    .iter()
                    .map(|(k, v)| format!("{}={}", crate::codec::url_encode(k, false), crate::codec::url_encode(v, false)))
                    .collect::<Vec<_>>()
                    .join("&");
                content_type.get_or_insert_with(|| "application/x-www-form-urlencoded".into());
            }
            apply_openapi_security(
                doc,
                op,
                &mut headers,
                &mut query_pairs,
                &mut cookies,
            );
            if !cookies.is_empty() {
                headers.push(("Cookie".into(), cookies.join("; ")));
            }
            if let Some(ct) = content_type {
                if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                    headers.push(("Content-Type".into(), ct));
                }
            }

            let clean_path = if path.starts_with('/') { path } else { format!("/{path}") };
            let mut full_url = format!("{base}{clean_path}");
            if !query_pairs.is_empty() {
                let q = query_pairs
                    .iter()
                    .map(|(k, v)| format!("{}={}", crate::codec::url_encode(k, false), crate::codec::url_encode(v, false)))
                    .collect::<Vec<_>>()
                    .join("&");
                full_url.push('?');
                full_url.push_str(&q);
            }
            let op_name = op
                .get("operationId")
                .or_else(|| op.get("summary"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{} {raw_path}", method.to_ascii_uppercase()));
            out.push(ImportedRequest {
                name: op_name,
                base: BaseRequest {
                    method: method.to_ascii_uppercase(),
                    url: full_url,
                    headers,
                    body,
                    custom_points: Vec::new(),
                },
                response_status: None,
                response_raw: None,
                response_mime: None,
            });
        }
    }
    Ok(out)
}

fn apply_openapi_security(
    doc: &Value,
    op: &serde_json::Map<String, Value>,
    headers: &mut Vec<(String, String)>,
    query_pairs: &mut Vec<(String, String)>,
    cookies: &mut Vec<String>,
) {
    let Some(reqs) = op.get("security").or_else(|| doc.get("security")).and_then(Value::as_array) else {
        return;
    };
    // Empty `security: []` explicitly opts out of inherited document-level auth.
    let Some(first_req) = reqs.first().and_then(Value::as_object) else {
        return;
    };
    let schemes = doc
        .pointer("/components/securitySchemes")
        .or_else(|| doc.get("securityDefinitions"))
        .and_then(Value::as_object);
    let Some(schemes) = schemes else {
        return;
    };
    for scheme_name in first_req.keys() {
        let Some(raw_scheme) = schemes.get(scheme_name) else {
            continue;
        };
        let scheme = resolve_ref(doc, raw_scheme);
        let Some(kind) = scheme.get("type").and_then(Value::as_str) else {
            continue;
        };
        match kind.to_ascii_lowercase().as_str() {
            "http" => {
                let auth_scheme = scheme
                    .get("scheme")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                    continue;
                }
                match auth_scheme.as_str() {
                    "bearer" => headers.push(("Authorization".into(), "Bearer YOUR_TOKEN".into())),
                    "basic" => {
                        let enc = crate::codec::base64_encode(b"user:pass", false, true);
                        headers.push(("Authorization".into(), format!("Basic {enc}")));
                    }
                    _ => {}
                }
            }
            "basic" => {
                if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                    let enc = crate::codec::base64_encode(b"user:pass", false, true);
                    headers.push(("Authorization".into(), format!("Basic {enc}")));
                }
            }
            "oauth2" | "openidconnect" => {
                if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                    headers.push(("Authorization".into(), "Bearer YOUR_TOKEN".into()));
                }
            }
            "apikey" => {
                let Some(name) = scheme.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) else {
                    continue;
                };
                match scheme.get("in").and_then(Value::as_str).unwrap_or("header") {
                    "header" => {
                        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
                            headers.push((name.to_string(), "YOUR_API_KEY".into()));
                        }
                    }
                    "query" => {
                        if !query_pairs.iter().any(|(k, _)| k == name) {
                            query_pairs.push((name.to_string(), "YOUR_API_KEY".into()));
                        }
                    }
                    "cookie" => {
                        let prefix = format!("{name}=");
                        if !cookies.iter().any(|c| c.starts_with(&prefix)) {
                            cookies.push(format!("{name}=YOUR_API_KEY"));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

// ---- Postman Collection v2.0 / v2.1 ---------------------------------------

fn subst_postman_vars(input: &str, vars: &HashMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

fn postman_url(url_val: &Value, vars: &HashMap<String, String>, base_override: Option<&str>) -> Option<String> {
    let raw = match url_val {
        Value::String(s) => subst_postman_vars(s, vars),
        Value::Object(obj) => {
            if let Some(r) = obj.get("raw").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                subst_postman_vars(r, vars)
            } else {
                let proto = obj.get("protocol").and_then(Value::as_str).unwrap_or("https");
                let host = match obj.get("host") {
                    Some(Value::String(s)) => subst_postman_vars(s, vars),
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| subst_postman_vars(s, vars))
                        .collect::<Vec<_>>()
                        .join("."),
                    _ => String::new(),
                };
                let port = obj.get("port").and_then(Value::as_str).map(|p| format!(":{p}")).unwrap_or_default();
                let path = match obj.get("path") {
                    Some(Value::String(s)) => subst_postman_vars(s, vars),
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| subst_postman_vars(s, vars))
                        .collect::<Vec<_>>()
                        .join("/"),
                    _ => String::new(),
                };
                let mut u = if host.is_empty() {
                    format!("/{}", path.trim_start_matches('/'))
                } else {
                    format!("{proto}://{host}{port}/{}", path.trim_start_matches('/'))
                };
                if let Some(q) = obj.get("query").and_then(Value::as_array) {
                    let pairs: Vec<String> = q
                        .iter()
                        .filter(|p| !p.get("disabled").and_then(Value::as_bool).unwrap_or(false))
                        .filter_map(|p| {
                            let k = subst_postman_vars(p.get("key")?.as_str()?, vars);
                            let v = subst_postman_vars(p.get("value").and_then(Value::as_str).unwrap_or(""), vars);
                            Some(format!("{}={}", crate::codec::url_encode(&k, false), crate::codec::url_encode(&v, false)))
                        })
                        .collect();
                    if !pairs.is_empty() {
                        u.push('?');
                        u.push_str(&pairs.join("&"));
                    }
                }
                u
            }
        }
        _ => return None,
    };
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Some(trimmed.to_string())
    } else if let Some(base) = base_override.map(str::trim).filter(|b| !b.is_empty()) {
        let p = if trimmed.starts_with('/') { trimmed.to_string() } else { format!("/{trimmed}") };
        Some(format!("{}{p}", base.trim_end_matches('/')))
    } else if !trimmed.is_empty() {
        Some(format!("https://{trimmed}"))
    } else {
        None
    }
}

fn apply_postman_auth(auth: &Value, vars: &HashMap<String, String>, headers: &mut Vec<(String, String)>) {
    let Some(kind) = auth.get("type").and_then(Value::as_str) else { return };
    let find_attr = |section: &str, key: &str| -> Option<String> {
        let sec = auth.get(section)?;
        if let Some(arr) = sec.as_array() {
            arr.iter()
                .find(|e| e.get("key").and_then(Value::as_str) == Some(key))
                .and_then(|e| e.get("value").and_then(Value::as_str))
                .map(|v| subst_postman_vars(v, vars))
        } else {
            sec.get(key).and_then(Value::as_str).map(|v| subst_postman_vars(v, vars))
        }
    };
    match kind {
        "bearer" => {
            if let Some(tok) = find_attr("bearer", "token") {
                if !tok.is_empty() && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                    headers.push(("Authorization".into(), format!("Bearer {tok}")));
                }
            }
        }
        "basic" => {
            let u = find_attr("basic", "username").unwrap_or_default();
            let p = find_attr("basic", "password").unwrap_or_default();
            if (!u.is_empty() || !p.is_empty()) && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                let enc = crate::codec::base64_encode(format!("{u}:{p}").as_bytes(), false, true);
                headers.push(("Authorization".into(), format!("Basic {enc}")));
            }
        }
        "apikey" => {
            if find_attr("apikey", "in").as_deref().unwrap_or("header") == "header" {
                if let (Some(k), Some(v)) = (find_attr("apikey", "key"), find_attr("apikey", "value")) {
                    if !k.is_empty() {
                        headers.push((k, v));
                    }
                }
            }
        }
        _ => {}
    }
}

fn walk_postman_items(
    items: &[Value],
    vars: &HashMap<String, String>,
    inherited_auth: Option<&Value>,
    base_override: Option<&str>,
    out: &mut Vec<ImportedRequest>,
) {
    for item in items {
        let local_auth = item.get("auth").or(inherited_auth);
        if let Some(children) = item.get("item").and_then(Value::as_array) {
            walk_postman_items(children, vars, local_auth, base_override, out);
            continue;
        }
        let Some(req) = item.get("request") else { continue };
        let name = item.get("name").and_then(Value::as_str).unwrap_or("Request").to_string();
        let (method, url_val, hdr_val, body_val, req_auth) = match req {
            Value::String(u) => ("GET".to_string(), Value::String(u.clone()), None, None, local_auth),
            Value::Object(obj) => (
                obj.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase(),
                obj.get("url").cloned().unwrap_or(Value::Null),
                obj.get("header"),
                obj.get("body"),
                obj.get("auth").or(local_auth),
            ),
            _ => continue,
        };
        let Some(url) = postman_url(&url_val, vars, base_override) else { continue };
        let mut headers = Vec::new();
        if let Some(arr) = hdr_val.and_then(Value::as_array) {
            for h in arr {
                if h.get("disabled").and_then(Value::as_bool).unwrap_or(false) {
                    continue;
                }
                if let (Some(k), Some(v)) = (h.get("key").and_then(Value::as_str), h.get("value").and_then(Value::as_str)) {
                    let k = subst_postman_vars(k, vars);
                    let v = subst_postman_vars(v, vars);
                    if !k.trim().is_empty() {
                        headers.push((k, v));
                    }
                }
            }
        }
        if let Some(auth) = req_auth {
            apply_postman_auth(auth, vars, &mut headers);
        }
        let mut body = String::new();
        if let Some(b) = body_val.and_then(Value::as_object) {
            match b.get("mode").and_then(Value::as_str).unwrap_or("") {
                "raw" => {
                    if let Some(raw) = b.get("raw").and_then(Value::as_str) {
                        body = subst_postman_vars(raw, vars);
                    }
                }
                "urlencoded" => {
                    if let Some(arr) = b.get("urlencoded").and_then(Value::as_array) {
                        body = arr
                            .iter()
                            .filter(|e| !e.get("disabled").and_then(Value::as_bool).unwrap_or(false))
                            .filter_map(|e| {
                                let k = subst_postman_vars(e.get("key")?.as_str()?, vars);
                                let v = subst_postman_vars(e.get("value").and_then(Value::as_str).unwrap_or(""), vars);
                                Some(format!("{}={}", crate::codec::url_encode(&k, false), crate::codec::url_encode(&v, false)))
                            })
                            .collect::<Vec<_>>()
                            .join("&");
                        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                            headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
                        }
                    }
                }
                "graphql" => {
                    if let Some(gql) = b.get("graphql").and_then(Value::as_object) {
                        let q = subst_postman_vars(gql.get("query").and_then(Value::as_str).unwrap_or(""), vars);
                        let vars_str = subst_postman_vars(gql.get("variables").and_then(Value::as_str).unwrap_or(""), vars);
                        let vars_json = serde_json::from_str::<Value>(&vars_str).unwrap_or_else(|_| serde_json::json!({}));
                        body = serde_json::json!({ "query": q, "variables": vars_json }).to_string();
                        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                            headers.push(("Content-Type".into(), "application/json".into()));
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(ImportedRequest {
            name,
            base: BaseRequest { method, url, headers, body, custom_points: Vec::new() },
            response_status: None,
            response_raw: None,
            response_mime: None,
        });
    }
}

fn import_postman(doc: &Value, base_override: Option<&str>) -> Result<Vec<ImportedRequest>, String> {
    let Some(items) = doc.get("item").and_then(Value::as_array) else {
        return Err("Postman collection is missing `item` array".into());
    };
    let mut vars = HashMap::new();
    if let Some(arr) = doc.get("variable").and_then(Value::as_array) {
        for v in arr {
            if let Some(k) = v.get("key").and_then(Value::as_str) {
                let val = v.get("value").and_then(Value::as_str).unwrap_or("").to_string();
                vars.insert(k.to_string(), val);
            }
        }
    }
    let mut out = Vec::new();
    walk_postman_items(items, &vars, doc.get("auth"), base_override, &mut out);
    Ok(out)
}

// ---- HAR 1.2 --------------------------------------------------------------

fn import_har(doc: &Value) -> Result<Vec<ImportedRequest>, String> {
    let Some(entries) = doc.pointer("/log/entries").and_then(Value::as_array) else {
        return Err("HAR file is missing `log.entries` array".into());
    };
    let mut out = Vec::new();
    for entry in entries {
        let Some(req) = entry.get("request") else { continue };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();
        let Some(url) = req.get("url").and_then(Value::as_str).filter(|u| u.starts_with("http://") || u.starts_with("https://")) else {
            continue;
        };
        let mut headers = Vec::new();
        if let Some(arr) = req.get("headers").and_then(Value::as_array) {
            for h in arr {
                if let (Some(k), Some(v)) = (h.get("name").and_then(Value::as_str), h.get("value").and_then(Value::as_str)) {
                    // Skip HTTP/2 pseudo-headers and hop-by-hop Content-Length
                    if !k.starts_with(':') && !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("host") {
                        headers.push((k.to_string(), v.to_string()));
                    }
                }
            }
        }
        let body = if let Some(pd) = req.get("postData") {
            if let Some(text) = pd.get("text").and_then(Value::as_str).filter(|t| !t.is_empty()) {
                text.to_string()
            } else if let Some(params) = pd.get("params").and_then(Value::as_array) {
                params
                    .iter()
                    .filter_map(|p| {
                        let k = p.get("name")?.as_str()?;
                        let v = p.get("value").and_then(Value::as_str).unwrap_or("");
                        Some(format!("{}={}", crate::codec::url_encode(k, false), crate::codec::url_encode(v, false)))
                    })
                    .collect::<Vec<_>>()
                    .join("&")
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let (response_status, response_raw, response_mime) = if let Some(resp) = entry.get("response") {
            let status_code = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
            let status_text = resp.get("statusText").and_then(Value::as_str).unwrap_or("");
            let status = if status_code > 0 {
                if status_text.is_empty() {
                    status_code.to_string()
                } else {
                    format!("{status_code} {status_text}")
                }
            } else {
                String::new()
            };
            let mut raw = if status.is_empty() {
                String::new()
            } else {
                format!("HTTP/1.1 {status}\r\n")
            };
            if let Some(rh) = resp.get("headers").and_then(Value::as_array) {
                for h in rh {
                    if let (Some(k), Some(v)) = (h.get("name").and_then(Value::as_str), h.get("value").and_then(Value::as_str)) {
                        // HAR `content.text` is already decompressed/unchunked, so drop stale framing headers.
                        if !k.starts_with(':')
                            && !k.eq_ignore_ascii_case("content-encoding")
                            && !k.eq_ignore_ascii_case("transfer-encoding")
                        {
                            raw.push_str(&format!("{k}: {v}\r\n"));
                        }
                    }
                }
            }
            let mime = resp
                .pointer("/content/mimeType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let resp_body = resp
                .pointer("/content/text")
                .and_then(Value::as_str)
                .map(|t| {
                    if resp.pointer("/content/encoding").and_then(Value::as_str) == Some("base64") {
                        String::from_utf8_lossy(&crate::codec::base64_decode(t)).into_owned()
                    } else {
                        t.to_string()
                    }
                })
                .unwrap_or_default();
            if !raw.is_empty() {
                raw.push_str("\r\n");
                raw.push_str(&resp_body);
            }
            (
                (!status.is_empty()).then_some(status),
                (!raw.is_empty()).then_some(raw),
                (!mime.is_empty()).then_some(mime),
            )
        } else {
            (None, None, None)
        };

        out.push(ImportedRequest {
            name: format!("{method} {url}"),
            base: BaseRequest { method, url: url.to_string(), headers, body, custom_points: Vec::new() },
            response_status,
            response_raw,
            response_mime,
        });
    }
    Ok(out)
}

// ---- GraphQL Introspection Schema -----------------------------------------

fn gql_type_syntax(t: &Value) -> String {
    let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "NON_NULL" => format!("{}!", t.get("ofType").map(gql_type_syntax).unwrap_or_else(|| "String".into())),
        "LIST" => format!("[{}]", t.get("ofType").map(gql_type_syntax).unwrap_or_else(|| "String".into())),
        _ => t.get("name").and_then(Value::as_str).unwrap_or("String").to_string(),
    }
}

fn gql_named_type<'a>(mut t: &'a Value) -> (Option<&'a str>, Option<&'a str>) {
    for _ in 0..8 {
        let kind = t.get("kind").and_then(Value::as_str);
        if matches!(kind, Some("NON_NULL" | "LIST")) {
            if let Some(inner) = t.get("ofType") {
                t = inner;
                continue;
            }
        }
        return (kind, t.get("name").and_then(Value::as_str));
    }
    (None, None)
}

fn gql_sample_value(t: &Value, types: &HashMap<&str, &Value>, depth: usize) -> Value {
    if depth > 4 {
        return Value::String("sample".into());
    }
    let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "NON_NULL" => t.get("ofType").map(|o| gql_sample_value(o, types, depth)).unwrap_or(Value::String("sample".into())),
        "LIST" => Value::Array(vec![t.get("ofType").map(|o| gql_sample_value(o, types, depth + 1)).unwrap_or(Value::String("sample".into()))]),
        "SCALAR" => match t.get("name").and_then(Value::as_str).unwrap_or("String") {
            "Int" => Value::Number(1.into()),
            "Float" => serde_json::json!(1.5),
            "Boolean" => Value::Bool(true),
            "ID" => Value::String("1".into()),
            _ => Value::String("sample".into()),
        },
        "ENUM" => t
            .get("name")
            .and_then(Value::as_str)
            .and_then(|n| types.get(n))
            .and_then(|def| def.get("enumValues").and_then(Value::as_array))
            .and_then(|vals| vals.first())
            .and_then(|v| v.get("name").and_then(Value::as_str))
            .map(|s| Value::String(s.to_string()))
            .unwrap_or_else(|| Value::String("DEFAULT".into())),
        "INPUT_OBJECT" => {
            let mut map = serde_json::Map::new();
            if let Some(def) = t.get("name").and_then(Value::as_str).and_then(|n| types.get(n)) {
                if let Some(fields) = def.get("inputFields").and_then(Value::as_array) {
                    for f in fields {
                        if let (Some(fname), Some(ftype)) = (f.get("name").and_then(Value::as_str), f.get("type")) {
                            map.insert(fname.to_string(), gql_sample_value(ftype, types, depth + 1));
                        }
                    }
                }
            }
            Value::Object(map)
        }
        _ => Value::String("sample".into()),
    }
}

fn gql_selection_set(t: &Value, types: &HashMap<&str, &Value>, depth: usize) -> String {
    let (kind, name) = gql_named_type(t);
    if !matches!(kind, Some("OBJECT" | "INTERFACE" | "UNION")) {
        return String::new();
    }
    if depth >= 2 {
        return " { __typename }".into();
    }
    let Some(def) = name.and_then(|n| types.get(n)) else {
        return " { __typename }".into();
    };
    let mut picks = Vec::new();
    if let Some(fields) = def.get("fields").and_then(Value::as_array) {
        for f in fields {
            let Some(fname) = f.get("name").and_then(Value::as_str) else { continue };
            let Some(ftype) = f.get("type") else { continue };
            let has_required_args = f
                .get("args")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|arg| arg.pointer("/type/kind").and_then(Value::as_str) == Some("NON_NULL")));
            if has_required_args {
                continue;
            }
            let (fk, _) = gql_named_type(ftype);
            if matches!(fk, Some("SCALAR" | "ENUM")) {
                picks.push(fname.to_string());
            } else if matches!(fk, Some("OBJECT")) && depth < 1 {
                let sub = gql_selection_set(ftype, types, depth + 1);
                if !sub.is_empty() {
                    picks.push(format!("{fname}{sub}"));
                }
            }
            if picks.len() >= 6 {
                break;
            }
        }
    }
    if picks.is_empty() {
        " { __typename }".into()
    } else {
        format!(" {{ {} }}", picks.join(" "))
    }
}

fn import_graphql_schema(doc: &Value, base_override: Option<&str>) -> Result<Vec<ImportedRequest>, String> {
    let endpoint = base_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://example.com/graphql")
        .to_string();
    let schema = doc
        .pointer("/data/__schema")
        .or_else(|| doc.pointer("/__schema"))
        .unwrap_or(doc);
    let Some(types_arr) = schema.get("types").and_then(Value::as_array) else {
        return Err("GraphQL schema JSON is missing `types` array".into());
    };
    let mut types: HashMap<&str, &Value> = HashMap::new();
    for t in types_arr {
        if let Some(name) = t.get("name").and_then(Value::as_str) {
            types.insert(name, t);
        }
    }

    let mut out = Vec::new();
    let roots = [
        ("query", schema.pointer("/queryType/name").and_then(Value::as_str)),
        ("mutation", schema.pointer("/mutationType/name").and_then(Value::as_str)),
    ];
    for (op_kind, root_name) in roots {
        let Some(root_def) = root_name.and_then(|n| types.get(n)) else { continue };
        let Some(fields) = root_def.get("fields").and_then(Value::as_array) else { continue };
        for f in fields {
            let Some(fname) = f.get("name").and_then(Value::as_str) else { continue };
            if fname.starts_with("__") {
                continue;
            }
            let mut var_decls = Vec::new();
            let mut arg_binds = Vec::new();
            let mut variables = serde_json::Map::new();
            if let Some(args) = f.get("args").and_then(Value::as_array) {
                for a in args {
                    let Some(aname) = a.get("name").and_then(Value::as_str) else { continue };
                    let Some(atype) = a.get("type") else { continue };
                    var_decls.push(format!("${aname}: {}", gql_type_syntax(atype)));
                    arg_binds.push(format!("{aname}: ${aname}"));
                    variables.insert(aname.to_string(), gql_sample_value(atype, &types, 0));
                }
            }
            let sel = f.get("type").map(|t| gql_selection_set(t, &types, 0)).unwrap_or_default();
            let query = if var_decls.is_empty() {
                format!("{op_kind} {fname} {{ {fname}{sel} }}")
            } else {
                format!(
                    "{op_kind} {fname}({}) {{ {fname}({}){sel} }}",
                    var_decls.join(", "),
                    arg_binds.join(", ")
                )
            };
            let body = serde_json::json!({
                "operationName": fname,
                "query": query,
                "variables": variables,
            })
            .to_string();
            out.push(ImportedRequest {
                name: format!("{op_kind} {fname}"),
                base: BaseRequest {
                    method: "POST".into(),
                    url: endpoint.clone(),
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body,
                    custom_points: Vec::new(),
                },
                response_status: None,
                response_raw: None,
                response_mime: None,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_openapi_3_with_refs_path_query_header_and_json_body() {
        let spec = r##"{
            "openapi": "3.0.3",
            "servers": [{"url": "https://{env}.shop.test/v1", "variables": {"env": {"default": "api"}}}],
            "components": {
                "schemas": {
                    "Order": {
                        "type": "object",
                        "properties": {
                            "itemId": {"type": "integer", "example": 7},
                            "email": {"type": "string", "format": "email"}
                        }
                    }
                }
            },
            "paths": {
                "/orders/{id}": {
                    "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
                    "post": {
                        "operationId": "updateOrder",
                        "parameters": [
                            {"name": "dryRun", "in": "query", "schema": {"type": "boolean"}},
                            {"name": "X-Tenant", "in": "header", "schema": {"type": "string", "default": "acme"}}
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Order"}
                                }
                            }
                        }
                    }
                }
            }
        }"##;
        let out = import_json(spec, ImportFormat::Auto, None).unwrap();
        assert_eq!(out.format, ImportFormat::OpenApi);
        assert_eq!(out.requests.len(), 1);
        let r = &out.requests[0];
        assert_eq!(r.base.method, "POST");
        assert_eq!(r.base.url, "https://api.shop.test/v1/orders/1?dryRun=true");
        assert!(r.base.headers.iter().any(|(k, v)| k == "X-Tenant" && v == "acme"));
        assert!(r.base.body.contains("\"itemId\":7"));
        assert!(r.base.body.contains("user@example.test"));
    }

    #[test]
    fn imports_postman_v2_nested_folders_vars_and_bearer_auth() {
        let col = r#"{
            "info": {"name": "Shop API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "variable": [{"key": "host", "value": "https://api.shop.test"}, {"key": "tok", "value": "secret99"}],
            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{tok}}"}]},
            "item": [{
                "name": "Users",
                "item": [{
                    "name": "Create User",
                    "request": {
                        "method": "POST",
                        "url": "{{host}}/users",
                        "body": {"mode": "urlencoded", "urlencoded": [{"key": "name", "value": "alice"}]}
                    }
                }]
            }]
        }"#;
        let out = import_json(col, ImportFormat::Auto, None).unwrap();
        assert_eq!(out.format, ImportFormat::Postman);
        assert_eq!(out.requests.len(), 1);
        let r = &out.requests[0].base;
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://api.shop.test/users");
        assert!(r.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer secret99"));
        assert_eq!(r.body, "name=alice");
    }

    #[test]
    fn imports_har_1_2_with_request_and_response() {
        let har = r#"{
            "log": {
                "version": "1.2",
                "entries": [{
                    "request": {
                        "method": "POST",
                        "url": "https://api.shop.test/cart",
                        "headers": [{"name": ":method", "value": "POST"}, {"name": "Content-Type", "value": "application/json"}],
                        "postData": {"text": "{\"sku\":\"A1\"}"}
                    },
                    "response": {
                        "status": 201,
                        "statusText": "Created",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"mimeType": "application/json", "text": "{\"id\":9}"}
                    }
                }]
            }
        }"#;
        let out = import_json(har, ImportFormat::Auto, None).unwrap();
        assert_eq!(out.format, ImportFormat::Har);
        assert_eq!(out.requests.len(), 1);
        let r = &out.requests[0];
        assert_eq!(r.base.url, "https://api.shop.test/cart");
        assert_eq!(r.base.body, "{\"sku\":\"A1\"}");
        assert_eq!(r.response_status.as_deref(), Some("201 Created"));
        assert!(r.response_raw.as_deref().unwrap().contains("{\"id\":9}"));
    }

    #[test]
    fn imports_graphql_introspection_schema_into_queries_and_mutations() {
        let schema = r#"{
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "types": [
                        {
                            "kind": "OBJECT",
                            "name": "Query",
                            "fields": [{
                                "name": "order",
                                "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}}],
                                "type": {"kind": "OBJECT", "name": "Order"}
                            }]
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Mutation",
                            "fields": [{
                                "name": "cancelOrder",
                                "args": [{"name": "input", "type": {"kind": "INPUT_OBJECT", "name": "CancelInput"}}],
                                "type": {"kind": "SCALAR", "name": "Boolean"}
                            }]
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Order",
                            "fields": [
                                {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID"}},
                                {"name": "status", "args": [], "type": {"kind": "SCALAR", "name": "String"}}
                            ]
                        },
                        {
                            "kind": "INPUT_OBJECT",
                            "name": "CancelInput",
                            "inputFields": [{"name": "reason", "type": {"kind": "SCALAR", "name": "String"}}]
                        }
                    ]
                }
            }
        }"#;
        let out = import_json(schema, ImportFormat::Auto, Some("https://api.shop.test/graphql")).unwrap();
        assert_eq!(out.format, ImportFormat::GraphQlSchema);
        assert_eq!(out.requests.len(), 2);
        let q = &out.requests[0].base;
        assert!(q.body.contains("query order($id: ID!) { order(id: $id) { id status } }"));
        let m = &out.requests[1].base;
        assert!(m.body.contains("mutation cancelOrder($input: CancelInput)"));
        assert!(m.body.contains("\"reason\":\"sample\""));
    }

    #[test]
    fn imports_openapi_3_yaml_with_security_schemes_and_opt_out() {
        let yaml = r#"
openapi: "3.0.3"
servers:
  - url: https://api.shop.test/v2
security:
  - BearerAuth: []
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
    ApiKeyHeader:
      type: apiKey
      in: header
      name: X-API-Key
    ApiKeyQuery:
      type: apiKey
      in: query
      name: api_key
    ApiKeyCookie:
      type: apiKey
      in: cookie
      name: session_key
paths:
  /orders:
    get:
      summary: List orders
  /public:
    get:
      summary: Public health
      security: []
  /partner:
    get:
      summary: Partner data
      security:
        - ApiKeyHeader: []
          ApiKeyQuery: []
          ApiKeyCookie: []
"#;
        let out = import_yaml(yaml, ImportFormat::Auto, None).unwrap();
        assert_eq!(out.format, ImportFormat::OpenApi);
        assert_eq!(out.requests.len(), 3);

        let orders = out.requests.iter().find(|r| r.name == "List orders").unwrap();
        assert_eq!(orders.base.url, "https://api.shop.test/v2/orders");
        assert!(orders.base.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer YOUR_TOKEN"));

        let public = out.requests.iter().find(|r| r.name == "Public health").unwrap();
        assert!(!public.base.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")));

        let partner = out.requests.iter().find(|r| r.name == "Partner data").unwrap();
        assert!(partner.base.url.contains("api_key=YOUR_API_KEY"));
        assert!(partner.base.headers.iter().any(|(k, v)| k == "X-API-Key" && v == "YOUR_API_KEY"));
        assert!(partner.base.headers.iter().any(|(k, v)| k == "Cookie" && v.contains("session_key=YOUR_API_KEY")));
    }

    #[test]
    fn import_file_handles_yaml_extension_and_swagger_basic_security() {
        let dir = std::env::temp_dir().join(format!("fp-yaml-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("api.yaml");
        let yaml = r#"
swagger: "2.0"
host: legacy.shop.test
basePath: /api
schemes:
  - https
securityDefinitions:
  BasicAuth:
    type: basic
security:
  - BasicAuth: []
paths:
  /items:
    get:
      operationId: getItems
"#;
        std::fs::write(&path, yaml).unwrap();
        let out = import_file(&path, ImportFormat::Auto, None).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(out.format, ImportFormat::OpenApi);
        assert_eq!(out.requests.len(), 1);
        assert_eq!(out.requests[0].base.url, "https://legacy.shop.test/api/items");
        assert!(out.requests[0]
            .base
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("Basic ")));
    }

    #[test]
    fn har_import_strips_stale_encoding_headers_from_response_raw() {
        let har = r#"{
            "log": {
                "version": "1.2",
                "entries": [{
                    "request": { "method": "GET", "url": "https://api.shop.test/data", "headers": [] },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "Content-Encoding", "value": "gzip"},
                            {"name": "Transfer-Encoding", "value": "chunked"}
                        ],
                        "content": {"mimeType": "application/json", "text": "{\"ok\":true}"}
                    }
                }]
            }
        }"#;
        let out = import_json(har, ImportFormat::Auto, None).unwrap();
        let raw = out.requests[0].response_raw.as_deref().unwrap();
        assert!(!raw.to_ascii_lowercase().contains("content-encoding:"));
        assert!(!raw.to_ascii_lowercase().contains("transfer-encoding:"));
        assert!(raw.contains("Content-Type: application/json"));
        assert!(raw.contains("{\"ok\":true}"));
    }
}
