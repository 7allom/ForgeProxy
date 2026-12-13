//! Insertion points: the places in a request where an active check substitutes a value.
//!
//! A [`BaseRequest`] is one request the crawler captured or built; [`BaseRequest::points`]
//! enumerates the query parameters, URL-encoded form fields, JSON values and cookies it carries,
//! and [`BaseRequest::apply`] rebuilds the request with one point's value replaced and every
//! other byte left intact. Active checks iterate the points and send prepared requests through
//! the engine, so a real `?id=5` is fuzzed in place rather than a parameter being appended.

/// How a request's body is structured, read from its Content-Type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyKind {
    /// `application/x-www-form-urlencoded`: `a=1&b=2`.
    Form,
    /// `application/json` (including GraphQL, whose variables are JSON).
    Json,
    /// `application/xml`, `text/xml`, `+xml` (or sniffed XML markup).
    Xml,
    /// `multipart/form-data; boundary=...`.
    Multipart,
    /// Anything else: the body is not taken apart.
    Opaque,
}

/// What kind of place a point is, for its label and for dedup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointKind {
    Query,
    Form,
    Json,
    GraphqlVariable,
    XmlElement,
    XmlAttribute,
    MultipartField,
    MultipartFilename,
    Cookie,
    Header,
    PathSegment,
    PathFilename,
    ParamName,
    WholeBody,
    Nested,
    Custom,
}

/// Which part of a request a user-marked custom insertion point lives in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustomTarget {
    Url,
    Body,
    Header(String),
}

/// A user-marked byte span inside a request's URL, header value, or body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomSpan {
    pub name: String,
    pub target: CustomTarget,
    pub start: usize,
    pub end: usize,
}

/// How a nested value is wrapped inside an outer insertion point.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NestedWrap {
    /// JSON serialized directly inside a string parameter, targeting a JSON pointer.
    JsonField(String),
    /// Base64 (standard or URL-safe) carrying raw text.
    Base64Raw { url_safe: bool, padded: bool },
    /// Base64 (standard or URL-safe) carrying JSON, targeting a JSON pointer.
    Base64Json { url_safe: bool, padded: bool, pointer: String },
    /// Base64 (standard or URL-safe) carrying `k=v&...` form pairs, targeting the nth pair.
    Base64Form { url_safe: bool, padded: bool, index: usize },
    /// A double-URL-encoded value inside an already-decoded parameter.
    UrlEncoded,
}

/// Where in the request a point lives, enough to rebuild the request around a new value.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Location {
    /// The nth `name=value` pair of the URL query string.
    Query(usize),
    /// The nth `name=value` pair's **name** in the URL query string.
    QueryName(usize),
    /// The nth `name=value` pair of a form-encoded body.
    Form(usize),
    /// The nth `name=value` pair's **name** in a form-encoded body.
    FormName(usize),
    /// A JSON value at this pointer (RFC 6901), e.g. `/variables/id`.
    Json(String),
    /// An XML element's text span in `body[start..end]`.
    XmlElement { start: usize, end: usize },
    /// An XML attribute value span in `body[start..end]` delimited by `quote` (`"` or `'`).
    XmlAttribute { start: usize, end: usize, quote: char },
    /// A multipart part body span in `body[start..end]`.
    MultipartField { start: usize, end: usize },
    /// A multipart part `filename="..."` value span in `body[start..end]`.
    MultipartFilename { start: usize, end: usize },
    /// The nth cookie in the `Cookie` request header.
    Cookie(usize),
    /// A whole request header value, by header name.
    Header(String),
    /// The nth non-empty segment of the URL path (0-based).
    PathSegment(usize),
    /// The entire request body.
    WholeBody,
    /// A value decoded out of an outer insertion point, modified, and re-encoded.
    Nested { outer: Box<Location>, outer_base: String, wrap: NestedWrap },
    /// A user-marked custom span.
    Custom(CustomSpan),
}

/// One place a value can be substituted, with its display name and original value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertionPoint {
    pub kind: PointKind,
    /// The parameter, field, key, cookie or header name.
    pub name: String,
    /// The value that was there, decoded where that is meaningful.
    pub base_value: String,
    loc: Location,
}

impl InsertionPoint {
    /// A short phrase naming this point for a finding, e.g. `query parameter "id"`.
    pub fn label(&self) -> String {
        match self.kind {
            PointKind::Query => format!("query parameter \"{}\"", self.name),
            PointKind::Form => format!("form field \"{}\"", self.name),
            PointKind::Json => format!("JSON value {}", self.name),
            PointKind::GraphqlVariable => format!("GraphQL variable \"{}\"", self.name),
            PointKind::XmlElement => format!("XML element \"{}\"", self.name),
            PointKind::XmlAttribute => format!("XML attribute \"{}\"", self.name),
            PointKind::MultipartField => format!("multipart field \"{}\"", self.name),
            PointKind::MultipartFilename => format!("multipart filename \"{}\"", self.name),
            PointKind::Cookie => format!("cookie \"{}\"", self.name),
            PointKind::Header => format!("\"{}\" header", self.name),
            PointKind::PathSegment => format!("URL path segment \"{}\"", self.name),
            PointKind::PathFilename => format!("URL path filename \"{}\"", self.name),
            PointKind::ParamName => format!("parameter name \"{}\"", self.name),
            PointKind::WholeBody => "entire request body".into(),
            PointKind::Nested => format!("nested value {}", self.name),
            PointKind::Custom => format!("custom point \"{}\"", self.name),
        }
    }
}

/// One request built from a base request with a single point substituted, ready to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl PreparedRequest {
    /// The request as an HTTP/1.1 message, the way history and evidence show it: request line,
    /// Host, the request's headers, a blank line and the body.
    pub fn to_raw(&self) -> String {
        let (host, path) = crate::http::split_url(&self.url);
        let mut out = format!("{} {} HTTP/1.1\n", self.method, if path.is_empty() { "/" } else { &path });
        if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            out.push_str(&format!("Host: {host}\n"));
        }
        let has_framing = self.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding")
        });
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("content-length") {
                out.push_str(&format!("{k}: {}\n", self.body.len()));
            } else {
                out.push_str(&format!("{k}: {v}\n"));
            }
        }
        if !has_framing && !self.body.is_empty() {
            out.push_str(&format!("Content-Length: {}\n", self.body.len()));
        }
        out.push('\n');
        out.push_str(&self.body);
        out
    }
}

/// A captured request an active check probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// User-marked custom insertion spans (from `§...§` markers or manual selection).
    pub custom_points: Vec<CustomSpan>,
}

impl BaseRequest {
    /// A simple GET of a URL, the shape the start-page audit uses.
    pub fn get(url: &str) -> Self {
        BaseRequest { method: "GET".into(), url: url.to_string(), headers: Vec::new(), body: String::new(), custom_points: Vec::new() }
    }

    /// Format as an HTTP/1.1 message (request line, Host, headers, blank line, body).
    pub fn to_raw(&self) -> String {
        PreparedRequest {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
        .to_raw()
    }

    /// A captured request (raw text, as history or Repeater holds it) to audit as it is, sent to
    /// `url`: its method, its headers -- cookies, tokens and content type included -- and its
    /// body. The headers the client writes itself are left out: the Host (the connection's own),
    /// a length that the probes' bodies would make wrong, and the framing of the connection.
    /// If the raw request contains paired `§...§` custom markers, they are stripped from the
    /// baseline request and recorded in `custom_points`.
    pub fn from_raw(url: &str, raw: &str) -> Self {
        let (method, _, headers, body) = crate::http::parse_raw_request(raw);
        let mut custom_points = Vec::new();
        let (url, url_spans) = extract_marked_spans(url, CustomTarget::Url, &mut custom_points);
        let _ = url_spans;
        let headers: Vec<(String, String)> = headers
            .into_iter()
            .filter(|(k, _)| {
                let k = k.trim().to_ascii_lowercase();
                !matches!(k.as_str(), "host" | "content-length" | "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "te" | "upgrade" | "expect")
            })
            .map(|(k, v)| {
                let (clean, _) = extract_marked_spans(&v, CustomTarget::Header(k.clone()), &mut custom_points);
                (k, clean)
            })
            .collect();
        let (body, _) = extract_marked_spans(&body, CustomTarget::Body, &mut custom_points);
        let method = if method.trim().is_empty() { "GET".to_string() } else { method };
        BaseRequest { method, url, headers, body, custom_points }
    }

    /// Attach a user-marked custom insertion span and return `self` for chaining.
    #[allow(dead_code)]
    pub fn with_custom_point(mut self, name: impl Into<String>, target: CustomTarget, start: usize, end: usize) -> Self {
        self.custom_points.push(CustomSpan { name: name.into(), target, start, end });
        self
    }

    /// What makes this request the same *endpoint* as another: its method, its path, and the
    /// names of its insertion points -- never their values. A crawl turns up the same endpoint
    /// under many values (`/s?q=hi`, `/s?q=there`), and auditing each of them repeats every
    /// probe for nothing, so the audit deduplicates on this. It mirrors `Form::signature`, so a
    /// form and a link to the same endpoint collapse together.
    pub fn signature(&self) -> String {
        let path = self.url.split(['?', '#']).next().unwrap_or(&self.url);
        let mut names: Vec<String> = self.points().into_iter().map(|p| p.name).collect();
        names.sort_unstable();
        format!("{} {} [{}]", self.method, path, names.join(","))
    }

    /// The body structure named by the Content-Type header.
    pub fn body_kind(&self) -> BodyKind {
        let ct = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        if ct.contains("multipart/form-data") && multipart_boundary(&self.headers).is_some() {
            BodyKind::Multipart
        } else if ct.contains("application/json") || ct.contains("+json") {
            BodyKind::Json
        } else if ct.contains("application/xml") || ct.contains("text/xml") || ct.contains("+xml") {
            BodyKind::Xml
        } else if ct.contains("application/x-www-form-urlencoded") {
            BodyKind::Form
        } else if self.body.is_empty() {
            BodyKind::Opaque
        } else {
            // A body with no (or an unknown) content type that still looks structured is taken as
            // that structure, matching how the intruder marks bodies.
            let t = self.body.trim();
            if t.starts_with('{') || t.starts_with('[') {
                BodyKind::Json
            } else if (t.starts_with("<?xml") || (t.starts_with('<') && t.ends_with('>'))) && !t.to_ascii_lowercase().starts_with("<!doctype html") {
                BodyKind::Xml
            } else if self.body.contains('=') && !t.starts_with('<') {
                BodyKind::Form
            } else {
                BodyKind::Opaque
            }
        }
    }

    /// Every primary insertion point in the request: user-marked custom spans, query parameters,
    /// body fields (form, JSON / GraphQL variables, XML elements & attributes, multipart fields &
    /// filenames), cookies, and nested encoded values decoded out of those parameters.
    pub fn points(&self) -> Vec<InsertionPoint> {
        let mut out = Vec::new();
        for span in &self.custom_points {
            let base_value = custom_span_value(self, span);
            out.push(InsertionPoint {
                kind: PointKind::Custom,
                name: span.name.clone(),
                base_value,
                loc: Location::Custom(span.clone()),
            });
        }
        for (i, (name, raw)) in query_pairs(&self.url).into_iter().enumerate() {
            out.push(InsertionPoint {
                kind: PointKind::Query,
                name,
                base_value: crate::codec::url_decode(&raw),
                loc: Location::Query(i),
            });
        }
        match self.body_kind() {
            BodyKind::Form => {
                for (i, (name, raw)) in form_pairs(&self.body).into_iter().enumerate() {
                    out.push(InsertionPoint {
                        kind: PointKind::Form,
                        name,
                        base_value: crate::codec::url_decode(&raw),
                        loc: Location::Form(i),
                    });
                }
            }
            BodyKind::Json => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&self.body) {
                    let is_gql = v.as_object().is_some_and(|m| m.get("query").and_then(|q| q.as_str()).is_some() && m.get("variables").is_some_and(|x| x.is_object()));
                    for (ptr, val) in json_leaves(&v) {
                        if is_gql && ptr.starts_with("/variables/") {
                            let var_name = ptr.trim_start_matches("/variables/").to_string();
                            out.push(InsertionPoint {
                                kind: PointKind::GraphqlVariable,
                                name: var_name,
                                base_value: val,
                                loc: Location::Json(ptr),
                            });
                        } else {
                            out.push(InsertionPoint {
                                kind: PointKind::Json,
                                name: ptr.clone(),
                                base_value: val,
                                loc: Location::Json(ptr),
                            });
                        }
                    }
                }
            }
            BodyKind::Xml => {
                for pt in xml_points(&self.body) {
                    out.push(pt);
                }
            }
            BodyKind::Multipart => {
                if let Some(boundary) = multipart_boundary(&self.headers) {
                    for pt in multipart_points(&self.body, &boundary) {
                        out.push(pt);
                    }
                }
            }
            BodyKind::Opaque => {}
        }
        for (i, (name, val)) in cookie_pairs(&self.headers).into_iter().enumerate() {
            out.push(InsertionPoint {
                kind: PointKind::Cookie,
                name,
                base_value: val,
                loc: Location::Cookie(i),
            });
        }
        // Discover values nested inside an encoding (JSON, Base64/Base64Url, or double-URL-encoded)
        // inside any of the outer parameter values above.
        let base_count = out.len();
        let mut nested = Vec::new();
        for pt in &out[..base_count] {
            if matches!(pt.kind, PointKind::Query | PointKind::Form | PointKind::Json | PointKind::GraphqlVariable | PointKind::Cookie | PointKind::XmlElement | PointKind::MultipartField) {
                discover_nested(pt, &mut nested);
            }
        }
        out.extend(nested);
        out
    }

    /// Additional structural insertion points audited at Standard/Thorough intensity:
    /// URL path segments and filename, query/form parameter names, and the whole request body.
    pub fn extended_points(&self) -> Vec<InsertionPoint> {
        let mut out = Vec::new();
        let segs = path_segments(&self.url);
        let last_idx = segs.len().saturating_sub(1);
        for (i, seg) in segs.iter().enumerate() {
            let decoded = crate::codec::url_decode(seg);
            let is_filename = i == last_idx && decoded.contains('.') && decoded != "." && decoded != "..";
            out.push(InsertionPoint {
                kind: if is_filename { PointKind::PathFilename } else { PointKind::PathSegment },
                name: if is_filename { decoded.clone() } else { format!("[{i}]:{decoded}") },
                base_value: decoded,
                loc: Location::PathSegment(i),
            });
        }
        for (i, (name, _)) in query_pairs(&self.url).into_iter().enumerate() {
            if !name.is_empty() {
                out.push(InsertionPoint {
                    kind: PointKind::ParamName,
                    name: format!("query:{name}"),
                    base_value: crate::codec::url_decode(&name),
                    loc: Location::QueryName(i),
                });
            }
        }
        if self.body_kind() == BodyKind::Form {
            for (i, (name, _)) in form_pairs(&self.body).into_iter().enumerate() {
                if !name.is_empty() {
                    out.push(InsertionPoint {
                        kind: PointKind::ParamName,
                        name: format!("form:{name}"),
                        base_value: crate::codec::url_decode(&name),
                        loc: Location::FormName(i),
                    });
                }
            }
        }
        if !self.body.is_empty() {
            out.push(InsertionPoint {
                kind: PointKind::WholeBody,
                name: "body".into(),
                base_value: self.body.clone(),
                loc: Location::WholeBody,
            });
        }
        out
    }

    /// Standard request headers that back-end apps frequently log, route on, or pass to queries.
    pub fn injectable_header_points(&self) -> Vec<InsertionPoint> {
        ["User-Agent", "Referer", "X-Forwarded-For", "X-Client-IP", "X-Original-URL", "X-Rewrite-URL"]
            .into_iter()
            .map(|h| self.header_point(h))
            .collect()
    }

    /// A point on a named request header (present or not), for the checks that probe a header
    /// such as Host. The base value is the header's current value, or empty when it is absent.
    pub fn header_point(&self, name: &str) -> InsertionPoint {
        let base_value = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        InsertionPoint {
            kind: PointKind::Header,
            name: name.to_string(),
            base_value,
            loc: Location::Header(name.to_string()),
        }
    }

    /// Rebuild the request with `point`'s value replaced by `value` (context-encoded), every other
    /// byte unchanged.
    pub fn apply(&self, point: &InsertionPoint, value: &str) -> PreparedRequest {
        self.apply_loc(&point.loc, value, false)
    }

    /// Rebuild the request with `point`'s value replaced by `value` **without** automatic
    /// percent/XML encoding, for checks that construct pre-encoded or structural test vectors.
    pub fn apply_raw(&self, point: &InsertionPoint, value: &str) -> PreparedRequest {
        self.apply_loc(&point.loc, value, true)
    }

    fn apply_loc(&self, loc: &Location, value: &str, raw: bool) -> PreparedRequest {
        let mut req = PreparedRequest {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
        };
        match loc {
            Location::Query(i) => {
                req.url = rebuild_query(&self.url, *i, value, raw);
            }
            Location::QueryName(i) => {
                req.url = rebuild_query_name(&self.url, *i, value, raw);
            }
            Location::Form(i) => {
                req.body = rebuild_form(&self.body, *i, value, raw);
                sync_len(&mut req);
            }
            Location::FormName(i) => {
                req.body = rebuild_form_name(&self.body, *i, value, raw);
                sync_len(&mut req);
            }
            Location::Json(ptr) => {
                if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&self.body) {
                    if let Some(slot) = v.pointer_mut(ptr) {
                        // a number stays a number when the value is one, so a typed API does not
                        // turn the probe away before it reaches any logic; anything else is a string
                        *slot = match (&*slot, value.parse::<serde_json::Number>()) {
                            (serde_json::Value::Number(_), Ok(n)) => serde_json::Value::Number(n),
                            _ => serde_json::Value::String(value.to_string()),
                        };
                    }
                    req.body = v.to_string();
                    sync_len(&mut req);
                }
            }
            Location::XmlElement { start, end } => {
                let rep = if raw { value.to_string() } else { xml_escape_text(value) };
                req.body = splice_str(&self.body, *start, *end, &rep);
                sync_len(&mut req);
            }
            Location::XmlAttribute { start, end, quote } => {
                let rep = if raw { value.to_string() } else { xml_escape_attr(value, *quote) };
                req.body = splice_str(&self.body, *start, *end, &rep);
                sync_len(&mut req);
            }
            Location::MultipartField { start, end } => {
                req.body = splice_str(&self.body, *start, *end, value);
                sync_len(&mut req);
            }
            Location::MultipartFilename { start, end } => {
                let rep = if raw { value.to_string() } else { value.replace(['"', '\r', '\n'], "_") };
                req.body = splice_str(&self.body, *start, *end, &rep);
                sync_len(&mut req);
            }
            Location::Cookie(i) => {
                rebuild_cookie(&mut req.headers, *i, value, raw);
            }
            Location::Header(name) => {
                set_header(&mut req.headers, name, value);
            }
            Location::PathSegment(i) => {
                req.url = rebuild_path_segment(&self.url, *i, value, raw);
            }
            Location::WholeBody => {
                req.body = value.to_string();
                sync_len(&mut req);
            }
            Location::Nested { outer, outer_base, wrap } => {
                let reencoded = apply_nested(outer_base, wrap, value);
                return self.apply_loc(outer, &reencoded, raw);
            }
            Location::Custom(span) => {
                apply_custom_span(&mut req, span, value);
                sync_len(&mut req);
            }
        }
        req
    }
}

/// Set a request header to `value`, adding it when it is not already present.
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    for (k, v) in headers.iter_mut() {
        if k.eq_ignore_ascii_case(name) {
            *v = value.to_string();
            return;
        }
    }
    headers.push((name.to_string(), value.to_string()));
}

/// Keep a prepared request's Content-Length header, if it has one, matching its body.
fn sync_len(req: &mut PreparedRequest) {
    for (k, v) in req.headers.iter_mut() {
        if k.eq_ignore_ascii_case("content-length") {
            *v = req.body.len().to_string();
        }
    }
}

/// The `name=value` pairs of a URL's query string, values still percent-encoded. A pair with no
/// `=` is kept with an empty value so its position is preserved.
fn query_pairs(url: &str) -> Vec<(String, String)> {
    let Some((_, q)) = url.split_once('?') else { return Vec::new() };
    let q = q.split('#').next().unwrap_or(q);
    pairs(q)
}

/// The `name=value` pairs of a form-encoded body.
fn form_pairs(body: &str) -> Vec<(String, String)> {
    pairs(body)
}

fn pairs(s: &str) -> Vec<(String, String)> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split('&')
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (kv.to_string(), String::new()),
        })
        .collect()
}

/// Rebuild a URL's query string with the nth pair's value set to `value`.
/// Every other pair is left exactly as it was written, `a=` and `a` alike.
fn rebuild_query(url: &str, index: usize, value: &str, raw: bool) -> String {
    let (base, q) = match url.split_once('?') {
        Some((b, q)) => (b, q),
        None => return url.to_string(),
    };
    let (q, frag) = match q.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (q, None),
    };
    let rebuilt = replace_pair(q, index, value, raw);
    match frag {
        Some(f) => format!("{base}?{rebuilt}#{f}"),
        None => format!("{base}?{rebuilt}"),
    }
}

/// Rebuild a URL's query string with the nth pair's **name** replaced by `value`.
fn rebuild_query_name(url: &str, index: usize, value: &str, raw: bool) -> String {
    let (base, q) = match url.split_once('?') {
        Some((b, q)) => (b, q),
        None => return url.to_string(),
    };
    let (q, frag) = match q.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (q, None),
    };
    let rebuilt = replace_pair_name(q, index, value, raw);
    match frag {
        Some(f) => format!("{base}?{rebuilt}#{f}"),
        None => format!("{base}?{rebuilt}"),
    }
}

/// Rebuild a form body with the nth field's value set to `value`.
fn rebuild_form(body: &str, index: usize, value: &str, raw: bool) -> String {
    replace_pair(body, index, value, raw)
}

/// Rebuild a form body with the nth field's **name** set to `value`.
fn rebuild_form_name(body: &str, index: usize, value: &str, raw: bool) -> String {
    replace_pair_name(body, index, value, raw)
}

/// `&`-separated `name=value` pairs with the nth one's value replaced, the rest untouched.
fn replace_pair(s: &str, index: usize, value: &str, raw: bool) -> String {
    let enc = if raw { value.to_string() } else { crate::codec::url_encode(value, false) };
    s.split('&')
        .enumerate()
        .map(|(i, kv)| {
            if i != index {
                return kv.to_string();
            }
            let name = kv.split_once('=').map_or(kv, |(k, _)| k);
            format!("{name}={enc}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// `&`-separated `name=value` pairs with the nth one's **name** replaced, keeping its value.
fn replace_pair_name(s: &str, index: usize, value: &str, raw: bool) -> String {
    let enc = if raw { value.to_string() } else { crate::codec::url_encode(value, false) };
    s.split('&')
        .enumerate()
        .map(|(i, kv)| {
            if i != index {
                return kv.to_string();
            }
            match kv.split_once('=') {
                Some((_, v)) => format!("{enc}={v}"),
                None => enc.clone(),
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// The cookies carried in a `Cookie` request header, decoded, in order.
fn cookie_pairs(headers: &[(String, String)]) -> Vec<(String, String)> {
    let Some((_, v)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")) else {
        return Vec::new();
    };
    v.split(';')
        .filter_map(|c| {
            let c = c.trim();
            if c.is_empty() {
                return None;
            }
            match c.split_once('=') {
                Some((n, val)) => Some((n.trim().to_string(), val.to_string())),
                None => Some((c.to_string(), String::new())),
            }
        })
        .collect()
}

/// Rebuild the `Cookie` header with the nth non-empty cookie's value set to `value`.
fn rebuild_cookie(headers: &mut [(String, String)], index: usize, value: &str, raw: bool) {
    for (k, v) in headers.iter_mut() {
        if k.eq_ignore_ascii_case("cookie") {
            let mut cookies: Vec<(String, String)> = v
                .split(';')
                .map(|c| {
                    let lead: String = c.chars().take_while(|ch| ch.is_whitespace()).collect();
                    let body = c[lead.len()..].to_string();
                    (lead, body)
                })
                .collect();
            let mut seen = 0usize;
            for (_, body) in &mut cookies {
                if body.trim().is_empty() {
                    continue;
                }
                if seen == index {
                    // a raw `;`, comma or space would end the cookie (or start another), so the
                    // value is percent-encoded unless the caller explicitly asked for raw mode
                    let value = if raw { value.to_string() } else { crate::codec::url_encode(value, false) };
                    *body = match body.split_once('=') {
                        Some((n, _)) => format!("{n}={value}"),
                        None => format!("{body}={value}"),
                    };
                    break;
                }
                seen += 1;
            }
            *v = cookies.iter().map(|(lead, body)| format!("{lead}{body}")).collect::<Vec<_>>().join(";");
            return;
        }
    }
}

/// Splice `replacement` into `s` replacing byte range `start..end` (clamped safely to boundaries).
fn splice_str(s: &str, start: usize, end: usize, replacement: &str) -> String {
    if start > end || end > s.len() || !s.is_char_boundary(start) || !s.is_char_boundary(end) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() - (end - start) + replacement.len());
    out.push_str(&s[..start]);
    out.push_str(replacement);
    out.push_str(&s[end..]);
    out
}

/// Split a URL into `(origin_prefix, path, suffix_from_query_or_frag)`.
fn split_url_path(url: &str) -> (&str, &str, &str) {
    let suffix_at = url.find(['?', '#']).unwrap_or(url.len());
    let (before_suffix, suffix) = url.split_at(suffix_at);
    let path_start = if let Some(scheme) = before_suffix.find("://") {
        let after_scheme = scheme + 3;
        before_suffix[after_scheme..].find('/').map(|i| after_scheme + i).unwrap_or(before_suffix.len())
    } else {
        0
    };
    let (prefix, path) = before_suffix.split_at(path_start);
    (prefix, path, suffix)
}

/// Non-empty path segments of `url`, in order.
fn path_segments(url: &str) -> Vec<String> {
    let (_, path, _) = split_url_path(url);
    path.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// Rebuild `url` with the `index`-th non-empty path segment replaced by `value`.
fn rebuild_path_segment(url: &str, index: usize, value: &str, raw: bool) -> String {
    let (prefix, path, suffix) = split_url_path(url);
    let enc = if raw { value.to_string() } else { crate::codec::url_encode(value, false) };
    let mut seen = 0usize;
    let rebuilt: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else {
                let out = if seen == index { enc.clone() } else { seg.to_string() };
                seen += 1;
                out
            }
        })
        .collect();
    format!("{prefix}{}{suffix}", rebuilt.join("/"))
}

// ---- XML insertion points (elements and attributes, preserving every surrounding byte) -----

fn xml_escape_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn xml_escape_attr(s: &str, quote: char) -> String {
    let base = xml_escape_text(s);
    if quote == '\'' {
        base.replace('\'', "&apos;")
    } else {
        base.replace('"', "&quot;")
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Scan an XML body and return leaf element text nodes and attribute values with exact byte spans.
fn xml_points(body: &str) -> Vec<InsertionPoint> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<(String, usize)> = Vec::new();
    let mut out = Vec::new();

    while i < len {
        let Some(lt_rel) = body[i..].find('<') else { break };
        let lt = i + lt_rel;
        if lt + 1 >= len {
            break;
        }
        // Processing instruction <?...?>
        if body[lt..].starts_with("<?") {
            i = body[lt + 2..].find("?>").map(|k| lt + 2 + k + 2).unwrap_or(len);
            continue;
        }
        // Comment <!--...-->
        if body[lt..].starts_with("<!--") {
            i = body[lt + 4..].find("-->").map(|k| lt + 4 + k + 3).unwrap_or(len);
            continue;
        }
        // CDATA <![CDATA[...]]>
        if body[lt..].starts_with("<![CDATA[") {
            i = body[lt + 9..].find("]]>").map(|k| lt + 9 + k + 3).unwrap_or(len);
            continue;
        }
        // DOCTYPE or other declaration <!...>
        if body[lt..].starts_with("<!") {
            // Skip balanced brackets inside DOCTYPE internal subset if present
            let mut pos = lt + 2;
            let mut in_bracket = false;
            while pos < len {
                match bytes[pos] {
                    b'[' => in_bracket = true,
                    b']' => in_bracket = false,
                    b'>' if !in_bracket => {
                        pos += 1;
                        break;
                    }
                    _ => {}
                }
                pos += 1;
            }
            i = pos;
            continue;
        }
        // Closing tag </name>
        if bytes[lt + 1] == b'/' {
            let gt = body[lt + 2..].find('>').map(|k| lt + 2 + k).unwrap_or(len);
            if let Some((tag_path, content_start)) = stack.pop() {
                // Only record leaf elements (no child elements opened since content_start)
                if content_start <= lt {
                    let raw = &body[content_start..lt];
                    if !raw.contains('<') && !raw.trim().is_empty() {
                        out.push(InsertionPoint {
                            kind: PointKind::XmlElement,
                            name: tag_path,
                            base_value: xml_unescape(raw),
                            loc: Location::XmlElement { start: content_start, end: lt },
                        });
                    }
                }
            }
            i = (gt + 1).min(len);
            continue;
        }
        // Opening or self-closing tag <name attr="val" ...>
        let mut pos = lt + 1;
        while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' && bytes[pos] != b'/' {
            pos += 1;
        }
        let tag_name = &body[lt + 1..pos];
        if tag_name.is_empty() {
            i = lt + 1;
            continue;
        }
        let tag_path = if let Some((parent, _)) = stack.last() {
            format!("{parent}/{tag_name}")
        } else {
            format!("/{tag_name}")
        };
        // Parse attributes until `>` or `/>`
        let mut self_closing = false;
        while pos < len {
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len {
                break;
            }
            if bytes[pos] == b'>' {
                pos += 1;
                break;
            }
            if bytes[pos] == b'/' && pos + 1 < len && bytes[pos + 1] == b'>' {
                self_closing = true;
                pos += 2;
                break;
            }
            // Attribute name
            let attr_start = pos;
            while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'=' && bytes[pos] != b'>' && bytes[pos] != b'/' {
                pos += 1;
            }
            let attr_name = &body[attr_start..pos];
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < len && bytes[pos] == b'=' {
                pos += 1;
                while pos < len && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < len && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                    let quote = bytes[pos] as char;
                    pos += 1;
                    let val_start = pos;
                    while pos < len && bytes[pos] != quote as u8 {
                        pos += 1;
                    }
                    let val_end = pos;
                    if pos < len {
                        pos += 1;
                    }
                    if !attr_name.is_empty() && !attr_name.starts_with("xmlns") {
                        out.push(InsertionPoint {
                            kind: PointKind::XmlAttribute,
                            name: format!("{tag_path}/@{attr_name}"),
                            base_value: xml_unescape(&body[val_start..val_end]),
                            loc: Location::XmlAttribute { start: val_start, end: val_end, quote },
                        });
                    }
                }
            } else if attr_name.is_empty() {
                pos += 1;
            }
        }
        if !self_closing {
            stack.push((tag_path, pos));
        }
        i = pos;
    }
    out
}

// ---- Multipart/form-data insertion points (fields and filenames) ---------------------------

/// Extract the `boundary` token from a `Content-Type: multipart/form-data; boundary=...` header.
fn multipart_boundary(headers: &[(String, String)]) -> Option<String> {
    let ct = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.as_str())?;
    for part in ct.split(';').skip(1) {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let b = v.trim().trim_matches('"');
                if !b.is_empty() {
                    return Some(b.to_string());
                }
            }
        }
    }
    None
}

/// Extract field values and `filename="..."` attributes from a `multipart/form-data` body.
fn multipart_points(body: &str, boundary: &str) -> Vec<InsertionPoint> {
    let marker = format!("--{boundary}");
    let mut out = Vec::new();
    let mut search_from = 0usize;
    let mut part_index = 0usize;
    while let Some(rel) = body[search_from..].find(&marker) {
        let mut pos = search_from + rel + marker.len();
        if body[pos..].starts_with("--") {
            break;
        }
        if body[pos..].starts_with("\r\n") {
            pos += 2;
        } else if body[pos..].starts_with('\n') {
            pos += 1;
        } else {
            search_from = pos;
            continue;
        }
        let next_rel = body[pos..].find(&marker);
        let part_end_raw = next_rel.map(|r| pos + r).unwrap_or(body.len());
        let (header_end, body_start) = if let Some(h) = body[pos..part_end_raw].find("\r\n\r\n") {
            (pos + h, pos + h + 4)
        } else if let Some(h) = body[pos..part_end_raw].find("\n\n") {
            (pos + h, pos + h + 2)
        } else {
            search_from = part_end_raw;
            continue;
        };
        let mut body_end = part_end_raw;
        if body_end >= body_start + 2 && &body[body_end - 2..body_end] == "\r\n" {
            body_end -= 2;
        } else if body_end >= body_start + 1 && &body[body_end - 1..body_end] == "\n" {
            body_end -= 1;
        }
        let part_headers = &body[pos..header_end];
        let mut field_name = format!("part_{part_index}");
        for line in part_headers.lines() {
            if let Some((k, _)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-disposition") {
                    if let Some(n) = disposition_param(line, "name") {
                        field_name = n;
                    }
                    // Find exact byte range of `filename="..."` inside `body`
                    if let Some((fstart, fend)) = find_disposition_filename_span(body, pos, header_end) {
                        out.push(InsertionPoint {
                            kind: PointKind::MultipartFilename,
                            name: format!("{field_name}:filename"),
                            base_value: body[fstart..fend].to_string(),
                            loc: Location::MultipartFilename { start: fstart, end: fend },
                        });
                    }
                }
            }
        }
        out.push(InsertionPoint {
            kind: PointKind::MultipartField,
            name: field_name,
            base_value: body[body_start..body_end].to_string(),
            loc: Location::MultipartField { start: body_start, end: body_end },
        });
        part_index += 1;
        search_from = part_end_raw;
    }
    out
}

fn disposition_param(line: &str, key: &str) -> Option<String> {
    for seg in line.split(';').skip(1) {
        let seg = seg.trim();
        if let Some((k, v)) = seg.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

fn find_disposition_filename_span(body: &str, header_start: usize, header_end: usize) -> Option<(usize, usize)> {
    let slice = &body[header_start..header_end];
    let lower = slice.to_ascii_lowercase();
    let idx = lower.find("filename=")?;
    let after_eq = header_start + idx + "filename=".len();
    if after_eq < header_end && body.as_bytes()[after_eq] == b'"' {
        let val_start = after_eq + 1;
        let close = body[val_start..header_end].find('"')?;
        Some((val_start, val_start + close))
    } else {
        let val_end = body[after_eq..header_end].find([';', '\r', '\n']).map(|k| after_eq + k).unwrap_or(header_end);
        Some((after_eq, val_end))
    }
}

// ---- Nested encoded values (JSON, Base64/Base64Url, double-URL-encoded) --------------------

fn is_printable_text(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    if s.is_empty() || !s.chars().all(|c| c == '\t' || c == '\r' || c == '\n' || (!c.is_control())) {
        return None;
    }
    Some(s.to_string())
}

/// Detect Base64 or Base64Url encoding and return `(decoded_text, url_safe, padded)`.
fn try_decode_base64_value(val: &str) -> Option<(String, bool, bool)> {
    let s = val.trim();
    if s.len() < 8 {
        return None;
    }
    let has_url_chars = s.contains('-') || s.contains('_');
    let has_std_chars = s.contains('+') || s.contains('/');
    if has_url_chars && has_std_chars {
        return None;
    }
    let padded = s.ends_with('=');
    let valid_chars = s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'-' || b == b'_' || b == b'=');
    if !valid_chars {
        return None;
    }
    if !has_url_chars && !padded && s.len() % 4 == 1 {
        return None;
    }
    let bytes = if has_url_chars {
        crate::codec::base64url_decode(s)?
    } else {
        let decoded = crate::codec::base64_decode(s);
        // Verify round-trip so random words don't falsely decode
        let re = crate::codec::base64_encode(&decoded, false, padded);
        if re != s {
            return None;
        }
        decoded
    };
    let text = is_printable_text(&bytes)?;
    Some((text, has_url_chars, padded))
}

fn discover_nested(outer: &InsertionPoint, out: &mut Vec<InsertionPoint>) {
    let val = outer.base_value.trim();
    if val.is_empty() {
        return;
    }
    // 1. Direct JSON serialized inside a parameter value
    if (val.starts_with('{') && val.ends_with('}')) || (val.starts_with('[') && val.ends_with(']')) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(val) {
            for (ptr, leaf) in json_leaves(&v) {
                out.push(InsertionPoint {
                    kind: PointKind::Nested,
                    name: format!("{} -> JSON {ptr}", outer.name),
                    base_value: leaf,
                    loc: Location::Nested {
                        outer: Box::new(outer.loc.clone()),
                        outer_base: outer.base_value.clone(),
                        wrap: NestedWrap::JsonField(ptr),
                    },
                });
            }
            return;
        }
    }
    // 2. Base64 / Base64Url value carrying JSON, form pairs, or clearly encoded text
    if let Some((decoded, url_safe, padded)) = try_decode_base64_value(val) {
        let dt = decoded.trim();
        if (dt.starts_with('{') && dt.ends_with('}')) || (dt.starts_with('[') && dt.ends_with(']')) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(dt) {
                let leaves = json_leaves(&v);
                if !leaves.is_empty() {
                    for (ptr, leaf) in leaves {
                        out.push(InsertionPoint {
                            kind: PointKind::Nested,
                            name: format!("{} -> b64:JSON {ptr}", outer.name),
                            base_value: leaf,
                            loc: Location::Nested {
                                outer: Box::new(outer.loc.clone()),
                                outer_base: decoded.clone(),
                                wrap: NestedWrap::Base64Json { url_safe, padded, pointer: ptr },
                            },
                        });
                    }
                    return;
                }
            }
        }
        if decoded.contains('=') && decoded.contains('&') {
            for (i, (k, v)) in pairs(&decoded).into_iter().enumerate() {
                if !k.is_empty() {
                    out.push(InsertionPoint {
                        kind: PointKind::Nested,
                        name: format!("{} -> b64:{k}", outer.name),
                        base_value: crate::codec::url_decode(&v),
                        loc: Location::Nested {
                            outer: Box::new(outer.loc.clone()),
                            outer_base: decoded.clone(),
                            wrap: NestedWrap::Base64Form { url_safe, padded, index: i },
                        },
                    });
                }
            }
            return;
        }
        // Only treat as nested raw base64 text when padded or clearly structured text (avoid
        // false-triggering on ordinary words/hex tokens).
        if (padded || val.len() >= 12) && decoded.chars().any(|c| matches!(c, ' ' | ':' | '/' | '=' | '<' | '{')) {
            out.push(InsertionPoint {
                kind: PointKind::Nested,
                name: format!("{} -> b64", outer.name),
                base_value: decoded.clone(),
                loc: Location::Nested {
                    outer: Box::new(outer.loc.clone()),
                    outer_base: decoded,
                    wrap: NestedWrap::Base64Raw { url_safe, padded },
                },
            });
            return;
        }
    }
    // 3. Double-URL-encoded value (already decoded once by query/form, still holds %XX escapes)
    if has_percent_escape(val) {
        let decoded = crate::codec::url_decode(val);
        if decoded != val {
            out.push(InsertionPoint {
                kind: PointKind::Nested,
                name: format!("{} -> url", outer.name),
                base_value: decoded,
                loc: Location::Nested {
                    outer: Box::new(outer.loc.clone()),
                    outer_base: outer.base_value.clone(),
                    wrap: NestedWrap::UrlEncoded,
                },
            });
        }
    }
}

fn has_percent_escape(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len().saturating_sub(2) {
        if b[i] == b'%' && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            return true;
        }
    }
    false
}

fn apply_nested(outer_base: &str, wrap: &NestedWrap, value: &str) -> String {
    match wrap {
        NestedWrap::JsonField(ptr) => replace_json_leaf(outer_base, ptr, value),
        NestedWrap::Base64Raw { url_safe, padded } => crate::codec::base64_encode(value.as_bytes(), *url_safe, *padded),
        NestedWrap::Base64Json { url_safe, padded, pointer } => {
            let updated = replace_json_leaf(outer_base, pointer, value);
            crate::codec::base64_encode(updated.as_bytes(), *url_safe, *padded)
        }
        NestedWrap::Base64Form { url_safe, padded, index } => {
            let updated = replace_pair(outer_base, *index, value, false);
            crate::codec::base64_encode(updated.as_bytes(), *url_safe, *padded)
        }
        NestedWrap::UrlEncoded => crate::codec::url_encode(value, false),
    }
}

fn replace_json_leaf(json: &str, ptr: &str, value: &str) -> String {
    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(json) {
        if let Some(slot) = v.pointer_mut(ptr) {
            *slot = match (&*slot, value.parse::<serde_json::Number>()) {
                (serde_json::Value::Number(_), Ok(n)) => serde_json::Value::Number(n),
                _ => serde_json::Value::String(value.to_string()),
            };
        }
        return v.to_string();
    }
    json.to_string()
}

// ---- User-marked custom spans (`§...§`) ----------------------------------------------------

/// Extract paired `§...§` spans from `text`, returning the stripped clean text and appending any
/// discovered `CustomSpan`s to `out`.
fn extract_marked_spans(text: &str, target: CustomTarget, out: &mut Vec<CustomSpan>) -> (String, usize) {
    if !text.contains('§') {
        return (text.to_string(), 0);
    }
    let mut clean = String::with_capacity(text.len());
    let mut rest = text;
    let mut count = 0usize;
    while let Some(open) = rest.find('§') {
        clean.push_str(&rest[..open]);
        let after_open = &rest[open + '§'.len_utf8()..];
        let Some(close) = after_open.find('§') else {
            // Unpaired trailing `§`: keep verbatim
            clean.push('§');
            clean.push_str(after_open);
            rest = "";
            break;
        };
        let start = clean.len();
        clean.push_str(&after_open[..close]);
        let end = clean.len();
        count += 1;
        out.push(CustomSpan {
            name: format!("custom#{}", out.len() + 1),
            target: target.clone(),
            start,
            end,
        });
        rest = &after_open[close + '§'.len_utf8()..];
    }
    clean.push_str(rest);
    (clean, count)
}

fn custom_span_value(req: &BaseRequest, span: &CustomSpan) -> String {
    let src = match &span.target {
        CustomTarget::Url => req.url.as_str(),
        CustomTarget::Body => req.body.as_str(),
        CustomTarget::Header(name) => req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .unwrap_or(""),
    };
    if span.start <= span.end && span.end <= src.len() && src.is_char_boundary(span.start) && src.is_char_boundary(span.end) {
        src[span.start..span.end].to_string()
    } else {
        String::new()
    }
}

fn apply_custom_span(req: &mut PreparedRequest, span: &CustomSpan, value: &str) {
    match &span.target {
        CustomTarget::Url => {
            req.url = splice_str(&req.url, span.start, span.end, value);
        }
        CustomTarget::Body => {
            req.body = splice_str(&req.body, span.start, span.end, value);
        }
        CustomTarget::Header(name) => {
            for (k, v) in req.headers.iter_mut() {
                if k.eq_ignore_ascii_case(name) {
                    *v = splice_str(v, span.start, span.end, value);
                    return;
                }
            }
        }
    }
}

/// Every scalar leaf (string, number, bool) of a JSON value, as `(pointer, value-as-text)`.
/// Objects, arrays and null are walked but not themselves offered as points.
fn json_leaves(v: &serde_json::Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    walk_json("", v, &mut out);
    out
}

fn walk_json(prefix: &str, v: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match v {
        serde_json::Value::String(s) => out.push((prefix.to_string(), s.clone())),
        serde_json::Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        serde_json::Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                walk_json(&format!("{prefix}/{i}"), item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let esc = k.replace('~', "~0").replace('/', "~1");
                walk_json(&format!("{prefix}/{esc}"), val, out);
            }
        }
        serde_json::Value::Null => {}
    }
}

/// A fresh, unmistakable marker for one scan: lower-case letters and digits with a short fixed
/// prefix, random so a page that happens to echo an unrelated literal cannot trip a check and
/// two scans running at once never collide. Not a secret; it only has to be unlikely.
pub fn nonce() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let tail: String = (0..9)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect();
    format!("fpz{tail}")
}

#[cfg(test)]
mod tests {

    /// A captured request becomes a base to audit as it is: its method, body and the headers
    /// that describe it, without the ones the client writes itself.
    #[test]
    fn a_captured_request_is_audited_as_it_is() {
        let raw = "POST /api/search?page=2 HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/json\r\nContent-Length: 13\r\nCookie: sid=abc\r\nConnection: keep-alive\r\nAuthorization: Bearer t\r\n\r\n{\"q\":\"shoe\"}";
        let b = BaseRequest::from_raw("https://shop.test/api/search?page=2", raw);
        assert_eq!(b.method, "POST");
        assert_eq!(b.url, "https://shop.test/api/search?page=2");
        assert_eq!(b.body, "{\"q\":\"shoe\"}");
        let names: Vec<&str> = b.headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["Content-Type", "Cookie", "Authorization"], "Host, Content-Length and Connection are the client's to write");
        assert_eq!(b.body_kind(), BodyKind::Json);
        let points: Vec<String> = b.points().into_iter().map(|p| p.name).collect();
        assert_eq!(points, ["page", "/q", "sid"], "the query, the JSON field (by its pointer) and the cookie");
    }

    #[test]
    fn prepared_request_to_raw_includes_wire_content_length_for_body() {
        let raw = "POST /rest/user/login HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"q\":\"shoe\"}";
        let base = BaseRequest::from_raw("https://shop.test/rest/user/login", raw);
        let pt = base.points().into_iter().find(|p| p.name == "/q").expect("json point");
        let prepared = base.apply(&pt, "probe-value");
        let rendered = prepared.to_raw();
        let expected_cl = format!("Content-Length: {}\n", prepared.body.len());
        assert!(
            rendered.contains(&expected_cl),
            "POST with JSON body must include accurate Content-Length, got:\n{rendered}"
        );

        // Empty-body GET should not gain a Content-Length header
        let get_rendered = BaseRequest::get("https://shop.test/items").to_raw();
        assert!(
            !get_rendered.to_ascii_lowercase().contains("content-length"),
            "GET without body should not add Content-Length, got:\n{get_rendered}"
        );

        // Existing Transfer-Encoding should not be combined with Content-Length
        let chunked = PreparedRequest {
            method: "POST".into(),
            url: "https://shop.test/upload".into(),
            headers: vec![("Transfer-Encoding".into(), "chunked".into())],
            body: "hello".into(),
        }
        .to_raw();
        assert!(
            !chunked.to_ascii_lowercase().contains("content-length"),
            "Transfer-Encoding request should not gain Content-Length, got:\n{chunked}"
        );

        // Stale Content-Length is corrected to the body byte length
        let stale = PreparedRequest {
            method: "POST".into(),
            url: "https://shop.test/api".into(),
            headers: vec![("Content-Length".into(), "999".into())],
            body: "abc".into(),
        }
        .to_raw();
        assert!(stale.contains("Content-Length: 3\n"), "stale Content-Length should be synced, got:\n{stale}");
        assert!(!stale.contains("Content-Length: 999"));
    }

    use super::*;
    use crate::test_utils::assert_table;

    fn names(points: &[InsertionPoint]) -> Vec<String> {
        points.iter().map(|p| format!("{:?}:{}", p.kind, p.name)).collect()
    }

    #[test]
    fn points_enumerate_query_form_json_and_cookies() {
        // query parameters
        let req = BaseRequest::get("https://a.test/search?q=hi&id=5");
        let pts = req.points();
        assert_eq!(names(&pts), ["Query:q", "Query:id"]);
        assert_eq!(pts[1].base_value, "5");
        assert_eq!(req.apply(&pts[1], "9' OR 1").url, "https://a.test/search?q=hi&id=9%27%20OR%201");

        // the fragment and the untouched parameter survive
        let req = BaseRequest::get("https://a.test/p?a=1&b=2#frag");
        let pts = req.points();
        assert_eq!(req.apply(&pts[0], "X").url, "https://a.test/p?a=X&b=2#frag");

        // form body
        let mut req = BaseRequest::get("https://a.test/login");
        req.method = "POST".into();
        req.headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
        req.headers.push(("Content-Length".into(), "11".into()));
        req.body = "user=a&pw=b".into();
        let pts = req.points();
        assert_eq!(names(&pts), ["Form:user", "Form:pw"]);
        let prepared = req.apply(&pts[0], "x y");
        assert_eq!(prepared.body, "user=x%20y&pw=b");
        assert_eq!(prepared.headers.iter().find(|(k, _)| k == "Content-Length").unwrap().1, prepared.body.len().to_string());

        // json body, nested
        let mut req = BaseRequest::get("https://a.test/graphql");
        req.method = "POST".into();
        req.headers.push(("Content-Type".into(), "application/json".into()));
        req.body = r#"{"variables":{"id":7,"name":"bob"},"ok":true}"#.into();
        let pts = req.points();
        assert_eq!(names(&pts), ["Json:/variables/id", "Json:/variables/name", "Json:/ok"]);
        let prepared = req.apply(&pts[1], "zz");
        let back: serde_json::Value = serde_json::from_str(&prepared.body).unwrap();
        assert_eq!(back["variables"]["name"], "zz");

        // cookies
        let mut req = BaseRequest::get("https://a.test/");
        req.headers.push(("Cookie".into(), "sid=abc; theme=dark".into()));
        let pts = req.points();
        assert_eq!(names(&pts), ["Cookie:sid", "Cookie:theme"]);
        let prepared = req.apply(&pts[0], "NEW");
        assert_eq!(prepared.headers.iter().find(|(k, _)| k == "Cookie").unwrap().1, "sid=NEW; theme=dark");
    }

    #[test]
    fn body_kind_matrix() {
        let cases = [
            ("explicit json", "application/json", "{}", BodyKind::Json),
            ("explicit form", "application/x-www-form-urlencoded", "a=1", BodyKind::Form),
            ("graphql +json", "application/graphql+json", "{}", BodyKind::Json),
            ("sniffed json", "", "{\"a\":1}", BodyKind::Json),
            ("sniffed form", "", "a=1&b=2", BodyKind::Form),
            ("opaque text", "text/plain", "hello", BodyKind::Opaque),
        ];
        assert_table!(cases, |(name, ct, body, want)| {
            let mut req = BaseRequest::get("https://a.test/");
            if !ct.is_empty() {
                req.headers.push(("Content-Type".into(), ct.to_string()));
            }
            req.body = body.to_string();
            assert_eq!(req.body_kind(), want, "{name}");
        });
    }

    #[test]
    fn a_nonce_is_fresh_and_well_formed() {
        let a = nonce();
        let b = nonce();
        assert_ne!(a, b, "two nonces differ");
        assert!(a.starts_with("fpz") && a.len() == 12);
        assert!(a.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    fn other_parameters_keep_their_exact_spelling() {
        let base = BaseRequest::get("https://a.test/p?a=&b&c=1");
        let c = base.points().into_iter().find(|p| p.name == "c").unwrap();
        assert_eq!(base.apply(&c, "x y").url, "https://a.test/p?a=&b&c=x%20y");
    }

    #[test]
    fn a_cookie_probe_cannot_split_into_more_cookies() {
        let base = BaseRequest { method: "GET".into(), url: "https://a.test/".into(), headers: vec![("Cookie".into(), "s=1; t=2".into())], body: String::new(), custom_points: Vec::new() };
        let s = base.points().into_iter().find(|p| p.name == "s").unwrap();
        let cookie = base.apply(&s, "1; admin=1").headers[0].1.clone();
        assert_eq!(cookie, "s=1%3b%20admin%3d1; t=2");
    }

    #[test]
    fn a_numeric_json_value_stays_a_number_for_a_numeric_probe() {
        let base = BaseRequest { method: "POST".into(), url: "https://a.test/".into(), headers: vec![("Content-Type".into(), "application/json".into())], body: r#"{"id":5}"#.into(), custom_points: Vec::new() };
        let id = base.points().into_iter().next().unwrap();
        assert_eq!(base.apply(&id, "7").body, r#"{"id":7}"#);
        assert_eq!(base.apply(&id, "7'").body, r#"{"id":"7'"}"#);
    }

    #[test]
    fn xml_elements_and_attributes_preserve_surrounding_markup() {
        let mut req = BaseRequest::get("https://a.test/soap");
        req.method = "POST".into();
        req.headers.push(("Content-Type".into(), "application/xml".into()));
        req.headers.push(("Content-Length".into(), "0".into()));
        req.body = r#"<?xml version="1.0"?><order id="42" lang='en'><item>book</item><qty>3</qty></order>"#.into();
        assert_eq!(req.body_kind(), BodyKind::Xml);
        let pts = req.points();
        assert_eq!(
            names(&pts),
            ["XmlAttribute:/order/@id", "XmlAttribute:/order/@lang", "XmlElement:/order/item", "XmlElement:/order/qty"]
        );
        // Encoded replacement escapes XML metacharacters
        let p_item = req.apply(&pts[2], "a<b&c");
        assert_eq!(p_item.body, r#"<?xml version="1.0"?><order id="42" lang='en'><item>a&lt;b&amp;c</item><qty>3</qty></order>"#);
        assert_eq!(p_item.headers.iter().find(|(k, _)| k == "Content-Length").unwrap().1, p_item.body.len().to_string());
        // Attribute replacement respects quote style
        let p_attr = req.apply(&pts[0], "9\"x");
        assert!(p_attr.body.contains(r#"id="9&quot;x""#), "{}", p_attr.body);
        // Raw mode leaves structural markup intact (for XML/entity probes)
        let p_raw = req.apply_raw(&pts[2], "&probe;");
        assert!(p_raw.body.contains("<item>&probe;</item>"), "{}", p_raw.body);
    }

    #[test]
    fn multipart_fields_and_filenames_are_enumerated_and_rebuilt() {
        let boundary = "----b123";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"pic.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--{boundary}--\r\n"
        );
        let mut req = BaseRequest::get("https://a.test/upload");
        req.method = "POST".into();
        req.headers.push(("Content-Type".into(), format!("multipart/form-data; boundary={boundary}")));
        req.headers.push(("Content-Length".into(), body.len().to_string()));
        req.body = body;
        assert_eq!(req.body_kind(), BodyKind::Multipart);
        let pts = req.points();
        assert_eq!(names(&pts), ["MultipartField:title", "MultipartFilename:upload:filename", "MultipartField:upload"]);
        assert_eq!(pts[0].base_value, "hello");
        assert_eq!(pts[1].base_value, "pic.png");
        let rep_file = req.apply(&pts[1], "test.txt");
        assert!(rep_file.body.contains("filename=\"test.txt\""), "{}", rep_file.body);
        assert!(rep_file.body.contains("\r\nPNGDATA\r\n"), "other part bytes untouched");
        let rep_field = req.apply(&pts[0], "world!");
        assert!(rep_field.body.contains("name=\"title\"\r\n\r\nworld!\r\n"), "{}", rep_field.body);
    }

    #[test]
    fn graphql_variables_are_distinguished_from_plain_json() {
        let mut req = BaseRequest::get("https://a.test/graphql");
        req.method = "POST".into();
        req.headers.push(("Content-Type".into(), "application/json".into()));
        req.body = r#"{"query":"query($id:ID!){user(id:$id){name}}","variables":{"id":42,"filter":{"role":"user"}}}"#.into();
        let pts = req.points();
        let gql: Vec<&InsertionPoint> = pts.iter().filter(|p| p.kind == PointKind::GraphqlVariable).collect();
        assert_eq!(gql.len(), 2);
        assert_eq!(gql[0].name, "id");
        assert_eq!(gql[1].name, "filter/role");
        let replaced = req.apply(gql[0], "99");
        let v: serde_json::Value = serde_json::from_str(&replaced.body).unwrap();
        assert_eq!(v["variables"]["id"], 99);
    }

    #[test]
    fn extended_points_cover_path_segments_filename_param_names_and_whole_body() {
        let mut req = BaseRequest::get("https://a.test/api/users/42/report.pdf?sort=asc#top");
        req.method = "POST".into();
        req.headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
        req.body = "filter=open".into();
        let ext = req.extended_points();
        assert_eq!(
            names(&ext),
            [
                "PathSegment:[0]:api",
                "PathSegment:[1]:users",
                "PathSegment:[2]:42",
                "PathFilename:report.pdf",
                "ParamName:query:sort",
                "ParamName:form:filter",
                "WholeBody:body",
            ]
        );
        // Replace path segment [2] ("42") -> "99", keeping query and fragment
        assert_eq!(req.apply(&ext[2], "99").url, "https://a.test/api/users/99/report.pdf?sort=asc#top");
        // Replace filename -> "other.txt"
        assert_eq!(req.apply(&ext[3], "other.txt").url, "https://a.test/api/users/42/other.txt?sort=asc#top");
        // Replace query param name
        assert_eq!(req.apply(&ext[4], "order").url, "https://a.test/api/users/42/report.pdf?order=asc#top");
        // Replace form param name
        assert_eq!(req.apply(&ext[5], "state").body, "state=open");
        // Replace whole body
        assert_eq!(req.apply(&ext[6], "RAWBODY").body, "RAWBODY");
    }

    #[test]
    fn nested_encoded_values_decode_substitute_and_reencode() {
        // 1. Base64-encoded JSON inside a query parameter
        let inner = r#"{"id":7,"role":"guest"}"#;
        let b64 = crate::codec::base64_encode(inner.as_bytes(), false, true);
        let req = BaseRequest::get(&format!("https://a.test/p?state={}", crate::codec::url_encode(&b64, false)));
        let pts = req.points();
        let nested_role = pts.iter().find(|p| p.kind == PointKind::Nested && p.name.contains("/role")).expect("nested b64 json role");
        assert_eq!(nested_role.base_value, "guest");
        let applied = req.apply(nested_role, "tester");
        let raw_state = applied.url.split("state=").nth(1).unwrap();
        let decoded_b64 = crate::codec::url_decode(raw_state);
        let decoded_json: serde_json::Value = serde_json::from_slice(&crate::codec::base64_decode(&decoded_b64)).unwrap();
        assert_eq!(decoded_json["role"], "tester");
        assert_eq!(decoded_json["id"], 7);

        // 2. Direct JSON inside a query parameter
        let req2 = BaseRequest::get("https://a.test/p?filter=%7B%22k%22%3A%22v%22%7D");
        let pts2 = req2.points();
        let nested_k = pts2.iter().find(|p| p.kind == PointKind::Nested && p.name.contains("/k")).expect("nested json k");
        let applied2 = req2.apply(nested_k, "newval");
        let decoded2 = crate::codec::url_decode(applied2.url.split("filter=").nth(1).unwrap());
        assert_eq!(decoded2, r#"{"k":"newval"}"#);

        // 3. Double-URL-encoded value
        let req3 = BaseRequest::get("https://a.test/p?next=%252Fhome");
        let pts3 = req3.points();
        let nested_url = pts3.iter().find(|p| p.kind == PointKind::Nested && p.name.contains("-> url")).expect("nested url");
        assert_eq!(nested_url.base_value, "/home");
        let applied3 = req3.apply(nested_url, "/admin");
        assert_eq!(applied3.url, "https://a.test/p?next=%252fadmin");
    }

    #[test]
    fn custom_marked_points_are_extracted_and_substituted() {
        let raw = "POST /items HTTP/1.1\r\nHost: a.test\r\nX-Custom: pre-§tok1§-post\r\nContent-Type: text/plain\r\n\r\nhello §world§!";
        let req = BaseRequest::from_raw("https://a.test/items/§42§", raw);
        assert_eq!(req.url, "https://a.test/items/42");
        assert_eq!(req.body, "hello world!");
        assert_eq!(req.headers.iter().find(|(k, _)| k == "X-Custom").unwrap().1, "pre-tok1-post");
        let custom: Vec<InsertionPoint> = req.points().into_iter().filter(|p| p.kind == PointKind::Custom).collect();
        assert_eq!(custom.len(), 3);
        assert_eq!(custom[0].base_value, "42");
        assert_eq!(custom[1].base_value, "tok1");
        assert_eq!(custom[2].base_value, "world");
        assert_eq!(req.apply(&custom[0], "99").url, "https://a.test/items/99");
        assert_eq!(req.apply(&custom[1], "ZZ").headers.iter().find(|(k, _)| k == "X-Custom").unwrap().1, "pre-ZZ-post");
        assert_eq!(req.apply(&custom[2], "mars").body, "hello mars!");
    }

    #[test]
    fn apply_raw_skips_percent_encoding_when_requested() {
        let req = BaseRequest::get("https://a.test/f?p=a");
        let pt = req.points().into_iter().next().unwrap();
        assert_eq!(req.apply(&pt, "../x").url, "https://a.test/f?p=..%2fx");
        assert_eq!(req.apply_raw(&pt, "..%2fx").url, "https://a.test/f?p=..%2fx");
    }
}
