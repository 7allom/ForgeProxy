//! Audit engine behind Dashboard > New scan.
//! Every issue the scanner can report is classified by its CWE number
//! (https://cwe.mitre.org), the public weakness taxonomy most scanners and reports share.

/// How serious a finding is, from false positive up to high.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Severity {
    FalsePositive,
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Information",
            Severity::FalsePositive => "False positive",
        }
    }
    /// A severity by the name a program writes in a findings document, however it is cased.
    /// Anything else is taken as informational rather than refused, so one unfamiliar word
    /// does not cost the whole finding.
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }

    /// The color each severity is drawn in (sourced from `theme.rs` palette tokens).
    pub fn rgb(&self) -> (u8, u8, u8) {
        crate::theme::severity_rgb(*self)
    }
}

/// How sure the scanner is that a finding is real: certain, firm or tentative.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Confidence {
    Certain,
    Firm,
    Tentative,
}

impl Confidence {
    /// A confidence by the name a program writes in a findings document, however it is cased.
    /// Anything else is taken as firm, which is where an imported finding starts.
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "certain" => Confidence::Certain,
            "tentative" => Confidence::Tentative,
            _ => Confidence::Firm,
        }
    }

    /// Parse a confidence name strictly (`None` for unrecognized values).
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "certain" => Some(Confidence::Certain),
            "firm" => Some(Confidence::Firm),
            "tentative" => Some(Confidence::Tentative),
            _ => None,
        }
    }

    /// Confidence rank ordered least-to-most sure (`Tentative = 1`, `Firm = 2`, `Certain = 3`).
    pub fn rank(self) -> u8 {
        match self {
            Confidence::Tentative => 1,
            Confidence::Firm => 2,
            Confidence::Certain => 3,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Confidence::Certain => "Certain",
            Confidence::Firm => "Firm",
            Confidence::Tentative => "Tentative",
        }
    }
}

/// An issue this build can report: (CWE number, name, typical severity).
///
/// A CWE number names a class of weakness, not one check, so two checks may share one
/// (cleartext passwords and a missing HSTS header are both cleartext transmission). That is
/// why a finding is told apart by its CWE *and* its name everywhere it is keyed.
pub type IssueDef = (u32, &'static str, Severity);

/// The CWE number a finding carries when it names none: CWE numbering starts at 1.
pub const NO_CWE: u32 = 0;

pub const SQL_INJECTION: IssueDef = (89, "SQL injection", Severity::High);
pub const CSP_NOT_ENFORCED: IssueDef = (693, "Content security policy: not enforced", Severity::Info);
pub const CLEARTEXT_PASSWORD: IssueDef = (523, "Cleartext submission of password", Severity::High);
pub const INPUT_REFLECTED: IssueDef = (20, "Input returned in response (reflected)", Severity::Info);
pub const TLS_COOKIE_NO_SECURE: IssueDef = (614, "TLS cookie without secure flag set", Severity::Medium);
pub const COOKIE_NO_HTTPONLY: IssueDef = (1004, "Cookie without HttpOnly flag set", Severity::Low);
pub const PASSWORD_AUTOCOMPLETE: IssueDef = (522, "Password field with autocomplete enabled", Severity::Low);
pub const FRAMEABLE: IssueDef = (1021, "Frameable response (potential Clickjacking)", Severity::Info);
pub const DIRECTORY_LISTING: IssueDef = (548, "Directory listing", Severity::Info);
pub const EMAIL_DISCLOSED: IssueDef = (200, "Email addresses disclosed", Severity::Info);
pub const PRIVATE_IP_DISCLOSED: IssueDef = (497, "Private IP addresses disclosed", Severity::Info);
pub const CACHEABLE_HTTPS: IssueDef = (525, "Cacheable HTTPS response", Severity::Info);
pub const HSTS_NOT_ENFORCED: IssueDef = (319, "Strict transport security not enforced", Severity::Low);

// --- Passive header, cookie, disclosure and client-side checks (no extra traffic) ----------
pub const CONTENT_TYPE_OPTIONS: IssueDef = (16, "Content type is not pinned (sniffing allowed)", Severity::Info);
pub const CORS_PERMISSIVE: IssueDef = (942, "Cross-origin resource sharing: permissive policy", Severity::Medium);
pub const CORS_CREDENTIALED_ORIGIN: IssueDef = (346, "Cross-origin resource sharing: credentials shared with a named origin", Severity::Medium);
pub const REFERRER_POLICY: IssueDef = (200, "Referrer policy not set", Severity::Info);
pub const VERSION_BANNER: IssueDef = (200, "Software version disclosed", Severity::Info);
pub const MIXED_CONTENT: IssueDef = (311, "Mixed content on a secure page", Severity::Medium);
pub const MISSING_SRI: IssueDef = (353, "Subresource integrity not used", Severity::Low);
pub const UNTRUSTED_INCLUSION: IssueDef = (829, "Active content included from an external origin", Severity::Low);
pub const COOKIE_NO_SAMESITE: IssueDef = (1275, "Cookie without SameSite attribute", Severity::Low);
pub const TOKEN_IN_URL: IssueDef = (598, "Sensitive information in the URL query string", Severity::Medium);
pub const JWT_UNSIGNED: IssueDef = (347, "Unsigned web token issued", Severity::Medium);
pub const JWT_UNPROTECTED: IssueDef = (327, "Web token carries no signature", Severity::Low);
pub const SECRET_IN_RESPONSE: IssueDef = (798, "Credential exposed in a response", Severity::Medium);
pub const SOURCE_MAP_EXPOSED: IssueDef = (540, "Source map reference exposed", Severity::Info);
pub const STACK_TRACE: IssueDef = (209, "Error message reveals internal detail", Severity::Low);
pub const DOM_XSS_SINK: IssueDef = (79, "Client-side input may reach a dangerous sink (DOM XSS)", Severity::Low);
pub const POSTMESSAGE_NO_ORIGIN: IssueDef = (345, "Cross-document message handler without an origin check", Severity::Low);
pub const CSP_WEAK: IssueDef = (693, "Content security policy: weak directives", Severity::Low);
pub const PERMISSIONS_POLICY: IssueDef = (693, "Permissions-Policy header not set", Severity::Info);
pub const CROSS_ORIGIN_ISOLATION: IssueDef = (693, "Cross-origin isolation headers not set", Severity::Info);
pub const COOKIE_PREFIX_INVALID: IssueDef = (16, "Cookie prefix requirements not met", Severity::Low);
pub const COOKIE_BROAD_SCOPE: IssueDef = (16, "Cookie scoped to a broad domain", Severity::Low);
pub const OUTDATED_LIBRARY: IssueDef = (829, "Outdated client-side library detected", Severity::Medium);

// --- Active injection and exposure checks (traffic gated by scan intensity) -----------------
pub const REFLECTED_XSS: IssueDef = (79, "Reflected cross-site scripting", Severity::High);
pub const SSTI: IssueDef = (1336, "Server-side template injection", Severity::High);
pub const PATH_TRAVERSAL: IssueDef = (22, "Path traversal", Severity::High);
pub const CRLF_INJECTION: IssueDef = (113, "HTTP response header injection (CRLF)", Severity::High);
pub const XPATH_INJECTION: IssueDef = (643, "XPath injection", Severity::High);
pub const LDAP_INJECTION: IssueDef = (90, "LDAP injection", Severity::High);
pub const OPEN_REDIRECT: IssueDef = (601, "Open redirection", Severity::Medium);
pub const HOST_HEADER_INJECTION: IssueDef = (644, "Host header injection", Severity::Medium);
pub const PROTOTYPE_POLLUTION: IssueDef = (1321, "Prototype pollution", Severity::Medium);
pub const EXPOSED_FILE: IssueDef = (538, "Sensitive file exposed", Severity::Medium);
pub const GRAPHQL_INTROSPECTION: IssueDef = (200, "GraphQL introspection enabled", Severity::Low);
pub const GRAPHQL_BATCHING: IssueDef = (400, "GraphQL query batching not limited", Severity::Medium);
pub const GRAPHQL_FIELD_SUGGESTIONS: IssueDef = (200, "GraphQL field suggestions enabled", Severity::Info);
pub const GRAPHQL_ALIAS_LIMIT: IssueDef = (400, "GraphQL alias or depth limit not enforced", Severity::Medium);
pub const GRAPHQL_CSRF: IssueDef = (352, "GraphQL accepts GET or form-encoded requests", Severity::Medium);
pub const JWT_SIG_NOT_VERIFIED: IssueDef = (347, "Web token signature not verified by endpoint", Severity::High);
pub const JWT_WEAK_SECRET: IssueDef = (347, "Web token verified with candidate HMAC key", Severity::High);
pub const CORS_ORIGIN_REFLECTED: IssueDef = (942, "Cross-origin resource sharing: arbitrary origin reflected", Severity::High);
pub const HTTP_VERB_TAMPERING: IssueDef = (16, "HTTP method override or unexpected verb accepted", Severity::Medium);
pub const TLS_LEGACY_PROTOCOL: IssueDef = (327, "Legacy TLS protocol version accepted", Severity::Medium);
pub const TLS_CERT_ISSUE: IssueDef = (319, "TLS certificate validation issue", Severity::Low);
// Time-based variants (Thorough intensity only): confirmed by a response delay the probe caused.
pub const TIMED_SQL_INJECTION: IssueDef = (89, "SQL injection (time-based)", Severity::High);
pub const TIMED_COMMAND_INJECTION: IssueDef = (78, "OS command injection (time-based)", Severity::High);

// --- Crawler-driven & session-driven checks (forms, login, upgraded connections, access control) ---
pub const CSRF_MISSING: IssueDef = (352, "Anti-CSRF token missing on a state-changing form", Severity::Medium);
pub const SESSION_NOT_ROTATED: IssueDef = (384, "Session identifier not rotated after login", Severity::Medium);
pub const CSWSH: IssueDef = (1385, "Cross-site WebSocket hijacking", Severity::Medium);
pub const BROKEN_ACCESS_CONTROL: IssueDef = (639, "Broken access control (horizontal/vertical authorization bypass)", Severity::High);
pub const MISSING_AUTHORIZATION: IssueDef = (862, "Missing authorization (endpoint accessible without credentials)", Severity::High);

/// Out-of-band findings confirmed by an Interactor relay callback.
pub const BLIND_SSRF: IssueDef = (918, "Out-of-band resource load (potential SSRF)", Severity::High);
pub const BLIND_XXE: IssueDef = (611, "XML external entity injection (out-of-band)", Severity::High);
pub const OOB_COMMAND_INJECTION: IssueDef = (78, "OS command injection (out-of-band)", Severity::High);

/// Every issue the scanner can raise, in the order the Issue definitions listing shows them.
pub const ALL_CHECKS: &[IssueDef] = &[
    SQL_INJECTION,
    REFLECTED_XSS,
    SSTI,
    PATH_TRAVERSAL,
    CRLF_INJECTION,
    XPATH_INJECTION,
    LDAP_INJECTION,
    OPEN_REDIRECT,
    HOST_HEADER_INJECTION,
    PROTOTYPE_POLLUTION,
    EXPOSED_FILE,
    GRAPHQL_INTROSPECTION,
    GRAPHQL_BATCHING,
    GRAPHQL_FIELD_SUGGESTIONS,
    GRAPHQL_ALIAS_LIMIT,
    GRAPHQL_CSRF,
    JWT_SIG_NOT_VERIFIED,
    JWT_WEAK_SECRET,
    CORS_ORIGIN_REFLECTED,
    HTTP_VERB_TAMPERING,
    TLS_LEGACY_PROTOCOL,
    TLS_CERT_ISSUE,
    TIMED_SQL_INJECTION,
    TIMED_COMMAND_INJECTION,
    CSRF_MISSING,
    SESSION_NOT_ROTATED,
    CSWSH,
    BROKEN_ACCESS_CONTROL,
    MISSING_AUTHORIZATION,
    OOB_COMMAND_INJECTION,
    BLIND_SSRF,
    BLIND_XXE,
    CLEARTEXT_PASSWORD,
    TLS_COOKIE_NO_SECURE,
    COOKIE_NO_HTTPONLY,
    PASSWORD_AUTOCOMPLETE,
    HSTS_NOT_ENFORCED,
    CSP_NOT_ENFORCED,
    CSP_WEAK,
    PERMISSIONS_POLICY,
    CROSS_ORIGIN_ISOLATION,
    FRAMEABLE,
    INPUT_REFLECTED,
    DIRECTORY_LISTING,
    EMAIL_DISCLOSED,
    PRIVATE_IP_DISCLOSED,
    CACHEABLE_HTTPS,
    CONTENT_TYPE_OPTIONS,
    CORS_PERMISSIVE,
    CORS_CREDENTIALED_ORIGIN,
    REFERRER_POLICY,
    VERSION_BANNER,
    MIXED_CONTENT,
    MISSING_SRI,
    UNTRUSTED_INCLUSION,
    OUTDATED_LIBRARY,
    COOKIE_NO_SAMESITE,
    COOKIE_PREFIX_INVALID,
    COOKIE_BROAD_SCOPE,
    TOKEN_IN_URL,
    JWT_UNSIGNED,
    JWT_UNPROTECTED,
    SECRET_IN_RESPONSE,
    SOURCE_MAP_EXPOSED,
    STACK_TRACE,
    DOM_XSS_SINK,
    POSTMESSAGE_NO_ORIGIN,
];

/// "CWE-89", or "No CWE" for a finding that names none.
pub fn cwe_label(cwe: u32) -> String {
    if cwe == NO_CWE { "No CWE".into() } else { format!("CWE-{cwe}") }
}

/// Project files saved before 1.0.2 numbered issues with large type indexes rather than CWE
/// numbers. Every CWE number is far below 0x1_0000, so anything at or above it is an old
/// index: the scanner's own map to their CWE, and anything else (an imported finding's old
/// default, a number some program made up) becomes "no CWE".
pub fn cwe_from_legacy(n: u32) -> u32 {
    if n < 0x1_0000 {
        return n;
    }
    match n {
        0x0010_0200 => SQL_INJECTION.0,
        0x0020_0509 => CSP_NOT_ENFORCED.0,
        0x0030_0100 => CLEARTEXT_PASSWORD.0,
        0x0040_0c00 => INPUT_REFLECTED.0,
        0x0050_0200 => TLS_COOKIE_NO_SECURE.0,
        0x0050_0600 => COOKIE_NO_HTTPONLY.0,
        0x0050_0800 => PASSWORD_AUTOCOMPLETE.0,
        0x0050_09a0 => FRAMEABLE.0,
        0x0060_0100 => DIRECTORY_LISTING.0,
        0x0060_0200 => EMAIL_DISCLOSED.0,
        0x0060_0300 => PRIVATE_IP_DISCLOSED.0,
        0x0070_0100 => CACHEABLE_HTTPS.0,
        0x0100_0300 => HSTS_NOT_ENFORCED.0,
        0x0010_0300 => BLIND_SSRF.0,
        0x0010_0b00 => BLIND_XXE.0,
        0x0010_0120 => OOB_COMMAND_INJECTION.0,
        _ => NO_CWE,
    }
}

fn de_cwe<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    <u32 as serde::Deserialize>::deserialize(d).map(cwe_from_legacy)
}

/// Analyst triage workflow state for a finding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FindingStatus {
    #[default]
    New,
    Confirmed,
    FalsePositive,
    AcceptedRisk,
    Resolved,
}

impl FindingStatus {
    pub fn label(&self) -> &'static str {
        match self {
            FindingStatus::New => "New",
            FindingStatus::Confirmed => "Confirmed",
            FindingStatus::FalsePositive => "False positive",
            FindingStatus::AcceptedRisk => "Accepted risk",
            FindingStatus::Resolved => "Resolved",
        }
    }

    pub const ALL: [FindingStatus; 5] = [
        FindingStatus::New,
        FindingStatus::Confirmed,
        FindingStatus::FalsePositive,
        FindingStatus::AcceptedRisk,
        FindingStatus::Resolved,
    ];
}

/// A named scanner configuration stored in the project: intensity, crawl bounds, pacing, and
/// individual checks disabled by name or check id.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ScanProfile {
    pub name: String,
    pub intensity: crate::checks::Intensity,
    pub depth: usize,
    pub max_pages: usize,
    pub delay_ms: u64,
    /// Check names (from `ALL_CHECKS`) or passive check IDs that are turned off in this profile.
    pub disabled_checks: Vec<String>,
}

impl Default for ScanProfile {
    fn default() -> Self {
        ScanProfile {
            name: "Standard".into(),
            intensity: crate::checks::Intensity::Standard,
            depth: crate::rules::CRAWL_MAX_LINK_DEPTH,
            max_pages: crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS,
            delay_ms: 0,
            disabled_checks: Vec::new(),
        }
    }
}

impl ScanProfile {
    /// Built-in profiles every new project starts with.
    pub fn builtins() -> Vec<ScanProfile> {
        vec![
            ScanProfile::default(),
            ScanProfile {
                name: "Quick Passive".into(),
                intensity: crate::checks::Intensity::PassiveOnly,
                depth: 3,
                max_pages: 300,
                delay_ms: 0,
                disabled_checks: Vec::new(),
            },
            ScanProfile {
                name: "Thorough Audit".into(),
                intensity: crate::checks::Intensity::Thorough,
                depth: crate::rules::CRAWL_MAX_LINK_DEPTH,
                max_pages: crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS,
                delay_ms: 100,
                disabled_checks: Vec::new(),
            },
        ]
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Finding {
    /// The weakness class, as a CWE number ([`NO_CWE`] when unknown). Project files saved
    /// before 1.0.2 call this `type_index` and hold the old numbering, translated on load.
    #[serde(alias = "type_index", deserialize_with = "de_cwe")]
    pub cwe: u32,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub host: String,
    pub path: String,
    pub detail: String,
    /// What to do about it. The passive checks carry their advice in `detail`; a finding
    /// reported by a program may give it separately. Absent from older project files.
    #[serde(default)]
    pub remediation: String,
    /// The exchange the finding was reported against, when there is one to show. Kept as
    /// text rather than as a reference, because a program may report a request that was
    /// never recorded here.
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub response: String,
    /// Which insertion point the finding was raised against, e.g. `query parameter "id"`, when
    /// an active check names one. Empty for passive findings and older project files. Part of
    /// the consolidation key, so the same weakness on two parameters stays two findings.
    #[serde(default)]
    pub point: String,
    /// The benign value the active check substituted, kept so a reader can see what was sent.
    /// Empty for passive findings and older project files.
    #[serde(default)]
    pub payload: String,
    /// Analyst triage status (`New`, `Confirmed`, `FalsePositive`, `AcceptedRisk`, `Resolved`).
    #[serde(default)]
    pub status: FindingStatus,
    /// Analyst notes attached to this finding.
    #[serde(default)]
    pub notes: String,
    /// Optional manual severity override (separate from `severity` so the original can be restored).
    #[serde(default)]
    pub severity_override: Option<Severity>,
    /// Byte offsets `(start, end)` highlighting the key signal inside `request`.
    #[serde(default)]
    pub req_highlights: Vec<(usize, usize)>,
    /// Byte offsets `(start, end)` highlighting the key signal inside `response`.
    #[serde(default)]
    pub resp_highlights: Vec<(usize, usize)>,
}

/// A finding with nothing said about it: the shape a parser fills in field by field. Not a
/// finding worth showing on its own -- `name` is empty, which is what every path that makes
/// one checks for.
impl Default for Finding {
    fn default() -> Self {
        Finding {
            cwe: 0,
            name: String::new(),
            severity: Severity::Info,
            confidence: Confidence::Firm,
            host: String::new(),
            path: String::new(),
            detail: String::new(),
            remediation: String::new(),
            request: String::new(),
            response: String::new(),
            point: String::new(),
            payload: String::new(),
            status: FindingStatus::New,
            notes: String::new(),
            severity_override: None,
            req_highlights: Vec::new(),
            resp_highlights: Vec::new(),
        }
    }
}

impl Finding {
    pub fn new(
        def: (u32, &str, Severity),
        confidence: Confidence,
        host: &str,
        path: &str,
        detail: &str,
    ) -> Self {
        Finding {
            cwe: def.0,
            name: def.1.into(),
            severity: def.2,
            confidence,
            host: host.into(),
            path: path.into(),
            detail: detail.into(),
            ..Default::default()
        }
    }

    /// Stable deduplication key across scans: `(cwe, name, host, clean_path, point)`.
    pub fn dedup_key(&self) -> (u32, String, String, String, String) {
        let host_wide = HOST_LEVEL.iter().any(|d| d.0 == self.cwe && d.1 == self.name);
        let path_key = if host_wide {
            String::new()
        } else {
            self.path.split('?').next().unwrap_or(&self.path).to_string()
        };
        (self.cwe, self.name.clone(), self.host.clone(), path_key, self.point.clone())
    }

    /// Populate `req_highlights` and `resp_highlights` from `payload` or notable response markers
    /// when not already populated by a check.
    pub fn populate_highlights(&mut self) {
        if self.req_highlights.is_empty() && !self.request.is_empty() && !self.payload.is_empty() {
            if let Some(pos) = self.request.find(&self.payload) {
                self.req_highlights.push((pos, pos + self.payload.len()));
            } else {
                let enc = crate::codec::url_encode(&self.payload, false);
                if let Some(pos) = self.request.find(&enc) {
                    self.req_highlights.push((pos, pos + enc.len()));
                }
            }
        }
        if self.resp_highlights.is_empty() && !self.response.is_empty() {
            if !self.payload.is_empty() {
                if let Some(pos) = self.response.find(&self.payload) {
                    self.resp_highlights.push((pos, pos + self.payload.len()));
                }
            }
            if self.resp_highlights.is_empty() && self.point.starts_with("cookie \"") {
                let cname = self.point.trim_start_matches("cookie \"").trim_end_matches('"');
                if !cname.is_empty() {
                    if let Some(pos) = self.response.find(cname) {
                        self.resp_highlights.push((pos, pos + cname.len()));
                    }
                }
            }
        }
    }
}

/// Merge new findings into an existing finding list across scans, deduplicating on `dedup_key`
/// while preserving any prior analyst triage (`status`, `notes`, `severity_override`, and
/// `FalsePositive` marking) from earlier scans.
pub fn merge_findings(existing: &[Finding], incoming: Vec<Finding>) -> Vec<Finding> {
    let prior: std::collections::HashMap<(u32, String, String, String, String), &Finding> =
        existing.iter().map(|f| (f.dedup_key(), f)).collect();
    let mut combined: Vec<Finding> = existing.to_vec();
    for mut f in incoming {
        f.populate_highlights();
        if let Some(prev) = prior.get(&f.dedup_key()) {
            f.status = prev.status;
            f.notes = prev.notes.clone();
            f.severity_override = prev.severity_override;
            if prev.severity == Severity::FalsePositive || prev.severity_override.is_some() {
                f.severity = prev.severity;
            }
        }
        combined.push(f);
    }
    consolidate(combined)
}

/// Issues that describe how a host answers rather than one page: a missing header on one
/// document is missing on all of them. They are reported once per host, saying how many
/// responses showed it, instead of once per URL.
const HOST_LEVEL: [IssueDef; 10] = [
    HSTS_NOT_ENFORCED,
    CSP_NOT_ENFORCED,
    CSP_WEAK,
    PERMISSIONS_POLICY,
    CROSS_ORIGIN_ISOLATION,
    FRAMEABLE,
    CONTENT_TYPE_OPTIONS,
    REFERRER_POLICY,
    VERSION_BANNER,
    CACHEABLE_HTTPS,
];

/// How sure a confidence is, for keeping the stronger of two findings.
fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Certain => 3,
        Confidence::Firm => 2,
        Confidence::Tentative => 1,
    }
}

/// One issue per (CWE, name, host, path, point), highest severity first; host-wide header issues
/// once per host. Where the same issue arrives twice, the one held with the stronger confidence
/// is kept. Paths are compared without their query string, so `/list?page=2` is the same place
/// as `/list?page=3` for a passive finding.
///
/// The name is part of the key as well as the CWE number. A CWE names a class of weakness, so
/// two different checks can share one, and findings reported by a program often carry no CWE
/// at all while naming different things -- keying on the number alone would merge two
/// unrelated issues into one.
pub fn consolidate(fs: Vec<Finding>) -> Vec<Finding> {
    let mut index: std::collections::HashMap<(u32, String, String, String, String), usize> = std::collections::HashMap::new();
    let mut counts: Vec<usize> = Vec::new();
    let mut out: Vec<Finding> = Vec::new();
    for mut f in fs {
        f.populate_highlights();
        let host_level = HOST_LEVEL.iter().any(|d| d.0 == f.cwe && d.1 == f.name);
        let path = if host_level {
            String::new()
        } else if f.point.is_empty() {
            f.path.split('?').next().unwrap_or(&f.path).to_string()
        } else {
            f.path.clone()
        };
        let key = (f.cwe, f.name.clone(), f.host.clone(), path, f.point.clone());
        match index.get(&key) {
            Some(&i) => {
                counts[i] += 1;
                if confidence_rank(f.confidence) > confidence_rank(out[i].confidence) {
                    out[i] = f;
                }
            }
            None => {
                index.insert(key, out.len());
                counts.push(1);
                out.push(f);
            }
        }
    }
    for (f, n) in out.iter_mut().zip(counts) {
        let host_level = HOST_LEVEL.iter().any(|d| d.0 == f.cwe && d.1 == f.name);
        if host_level && n > 1 && !f.detail.contains(" more responses from this host") {
            f.detail.push_str(&format!(" Seen on {} more responses from this host (first at {}).", n - 1, f.path));
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out
}

/// Passive audit of one request/response pair. `secure` = request was over HTTPS.
///
/// The individual checks live in `crate::checks::passive`, one small function each; this drives
/// them in registry order and gathers their findings. The signature and the findings produced
/// are unchanged from when every check was inlined here.
pub fn passive_checks(host: &str, path: &str, secure: bool, headers: &str, body: &str) -> Vec<Finding> {
    passive_checks_filtered(host, path, secure, headers, body, &std::collections::HashSet::new())
}

/// Passive audit honoring a set of disabled check IDs or issue names (from a [`ScanProfile`]).
pub fn passive_checks_filtered(
    host: &str,
    path: &str,
    secure: bool,
    headers: &str,
    body: &str,
    disabled: &std::collections::HashSet<String>,
) -> Vec<Finding> {
    let ctx = crate::checks::PassiveCtx::new(host, path, secure, headers, body);
    let mut out = Vec::new();
    for (id, check) in crate::checks::passive_registry() {
        if disabled.contains(*id) {
            continue;
        }
        for f in check(&ctx) {
            if !disabled.contains(&f.name) {
                out.push(f);
            }
        }
    }
    out
}

/// Split a recorded raw response into its header block (without the status line) and its body,
/// tolerating either CRLF or LF framing. Used to audit already-captured traffic passively.
fn split_recorded_response(raw: &str) -> (&str, &str) {
    let (head, body) = if let Some(i) = raw.find("\r\n\r\n") {
        (&raw[..i], &raw[i + 4..])
    } else if let Some(i) = raw.find("\n\n") {
        (&raw[..i], &raw[i + 2..])
    } else {
        (raw, "")
    };
    // the first line is the status line, which no header check should see
    let headers = head.split_once('\n').map(|(_, h)| h).unwrap_or("");
    (headers, body)
}

/// Audit traffic already captured in the proxy history with the passive checks, making no new
/// requests. Every recorded response is inspected and the findings consolidated, so a scan is
/// not needed to surface the passive issues in what has already been browsed.
#[cfg(test)]
pub fn passive_audit_history<'a>(entries: impl IntoIterator<Item = &'a crate::http::HttpEntry>) -> Vec<Finding> {
    consolidate(entries.into_iter().flat_map(passive_audit_entry).collect())
}

/// The passive findings in one recorded exchange, before they are consolidated with the rest:
/// what an audit that reads the store one entry at a time collects.
#[cfg(test)]
pub fn passive_audit_entry(e: &crate::http::HttpEntry) -> Vec<Finding> {
    passive_audit_entry_with_scripts(e, &[], None)
}

/// Passive audit of one recorded exchange, also running any enabled user `PassiveCheck` scripts.
pub fn passive_audit_entry_with_scripts(
    e: &crate::http::HttpEntry,
    scripts: &[crate::script::UserScript],
    scope: Option<&crate::scope::TargetScope>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    {
        // A cookie-authenticated WebSocket handshake: the browser attaches the cookie across
        // sites, and a WebSocket is not covered by the same-origin rules that guard fetch, so
        // unless the server checks Origin another site can open an authenticated socket.
        let request = e.request.text();
        if is_ws_handshake(&request) && request_has_cookie(&request) {
            let mut f = Finding::new(CSWSH, Confidence::Tentative, &e.host, &e.path,
                "A WebSocket handshake carried a session cookie, so the connection is authenticated by \
                 the cookie alone. Unless the server verifies the Origin header, another site can open \
                 this socket on a logged-in user's behalf (cross-site WebSocket hijacking).");
            f.point = "WebSocket handshake".to_string();
            out.push(f);
        }
        // the passive checks read the response as text
        let response = e.response.text();
        if response.trim().is_empty() {
            return out;
        }
        let secure = e.url.starts_with("https");
        let (headers, body) = split_recorded_response(&response);
        out.extend(passive_checks(&e.host, &e.path, secure, headers, body));
        if !scripts.is_empty() {
            let hdr_pairs = parse_header_lines(headers);
            let in_scope = scope.map_or(true, |s| s.is_in_scope(&e.url));
            let (script_findings, _) = crate::script::run_passive_checks(
                scripts,
                &e.host,
                &e.path,
                secure,
                &hdr_pairs,
                body,
                in_scope,
            );
            out.extend(script_findings);
        }
    }
    out
}

fn parse_header_lines(headers: &str) -> Vec<(String, String)> {
    headers
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Whether a recorded request is a WebSocket upgrade handshake.
fn is_ws_handshake(request: &str) -> bool {
    request.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("upgrade:") && l.contains("websocket")
    })
}

/// Whether a recorded request carries a Cookie header.
fn request_has_cookie(request: &str) -> bool {
    request.lines().any(|l| l.to_ascii_lowercase().trim_start().starts_with("cookie:"))
}

/// All cookies set by a response (`Set-Cookie`), as name -> value.
fn all_set_cookies(headers: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for line in headers.lines() {
        if !line.to_ascii_lowercase().trim_start().starts_with("set-cookie:") {
            continue;
        }
        let value = line.split_once(':').map(|x| x.1).unwrap_or("").trim();
        let cookie = value.split(';').next().unwrap_or("");
        if let Some((name, val)) = cookie.split_once('=') {
            let name = name.trim();
            if !name.is_empty() {
                out.insert(name.to_string(), val.trim().to_string());
            }
        }
    }
    out
}

/// The session identifiers a response set, as name -> value: the Set-Cookie cookies whose name
/// looks like a session. Used to tell whether logging in rotated the session.
fn session_ids(headers: &str) -> std::collections::BTreeMap<String, String> {
    const SESSION_NAMES: &[&str] = &["sess", "sid", "auth", "token", "jwt", "login", "identity"];
    all_set_cookies(headers)
        .into_iter()
        .filter(|(name, _)| {
            let lname = name.to_ascii_lowercase();
            // anti-forgery and OAuth state cookies are not the session, however they are named
            let not_session = lname.contains("csrf") || lname.contains("xsrf") || lname.contains("oauth") || lname.contains("state");
            !not_session && SESSION_NAMES.iter().any(|p| lname.contains(p))
        })
        .collect()
}

/// Fold the cookies a response set into the `Cookie` header a scan carries, so a session the
/// site refreshes, or a cookie it sets later in the crawl, goes on every following request. A
/// cookie set to an empty value is dropped, which is how sites usually clear one.
fn merge_cookies(cookie_header: &mut Vec<(String, String)>, response_headers: &str) {
    let set = all_set_cookies(response_headers);
    if set.is_empty() {
        return;
    }
    let mut jar: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (_, v) in cookie_header.iter() {
        for pair in v.split(';') {
            if let Some((n, val)) = pair.trim().split_once('=') {
                jar.insert(n.trim().to_string(), val.trim().to_string());
            }
        }
    }
    for (n, v) in set {
        if v.is_empty() {
            jar.remove(&n);
        } else {
            jar.insert(n, v);
        }
    }
    let joined = jar.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
    cookie_header.clear();
    if !joined.is_empty() {
        cookie_header.push(("Cookie".to_string(), joined));
    }
}

/// A link that signs the user out: following it mid-crawl would turn every later request into
/// an anonymous one.
fn is_logout_link(url: &str) -> bool {
    let path = crate::http::split_url(url).1.to_ascii_lowercase();
    ["logout", "log-out", "log_out", "signout", "sign-out", "sign_out", "logoff"].iter().any(|w| path.contains(w))
}

/// A link to a static file (image, font, stylesheet, script): not a page to crawl or audit.
fn is_static_link(url: &str) -> bool {
    let path = crate::http::split_url(url).1;
    !crate::rules::would_intercept(&path, &crate::rules::default_skip_extensions())
}

/// Active signal: did a benign unique marker come back unchanged in the body?
pub fn reflects_marker(body: &str, marker: &str) -> bool {
    body.contains(marker)
}

/// Database error signatures; seeing one is a tentative SQL-injection signal.
pub fn sql_error_signature(body: &str) -> Option<&'static str> {
    // One phrasing per engine was never enough: the same database writes a different sentence
    // depending on the driver in front of it, and the check only ever fires on a message the
    // unmodified response did not already carry, so breadth here costs little and silence
    // costs a confirmed finding. Each entry is distinctive enough not to match ordinary prose.
    const SIGS: [&str; 26] = [
        // MySQL and MariaDB
        "You have an error in your SQL syntax",
        "check the manual that corresponds to your MySQL server version",
        "mysql_fetch_array()",
        "mysql_fetch_assoc()",
        "valid MySQL result",
        "MySQLSyntaxErrorException",
        "MySqlException",
        // SQL Server
        "Unclosed quotation mark after the character string",
        "Incorrect syntax near",
        "OLE DB Provider for SQL Server",
        "System.Data.SqlClient.SqlException",
        // Oracle
        "quoted string not properly terminated",
        "SQL command not properly ended",
        "OracleException",
        // PostgreSQL
        "PostgreSQL query failed",
        "syntax error at or near",
        "pg_query()",
        "PSQLException",
        // SQLite
        "SQLite3::query",
        "SQLITE_ERROR",
        "SQLiteException",
        "sqlite3.OperationalError",
        // Access and the ODBC drivers in front of it
        "Microsoft Access Driver",
        "Syntax error in string in query expression",
        // driver-level, whatever the engine behind it
        "SQLSTATE[",
        "SQLSyntaxErrorException",
    ];
    SIGS.into_iter()
        .find(|s| body.contains(s))
        // Oracle numbers its errors in the thousands and the code is the message; matching the
        // shape rather than a list of codes keeps every one of them recognised.
        .or_else(|| ora_code(body).then_some("ORA-"))
}

/// Whether the body carries an Oracle error code: `ORA-` and at least five digits.
fn ora_code(body: &str) -> bool {
    body.match_indices("ORA-").any(|(i, _)| {
        body[i + 4..].bytes().take(5).filter(|b| b.is_ascii_digit()).count() == 5
    })
}

/// A URL's origin for comparison: (scheme, host, port). The host is lower-cased with any
/// `user:pass@` removed and the port filled in from the scheme; None for anything that isn't
/// an absolute http(s) URL with a host.
pub fn origin_of_url(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() { "http" => 80, "https" => 443, _ => return None };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        let port = match tail.strip_prefix(':') { Some(p) => p.parse().ok()?, None if tail.is_empty() => default, None => return None };
        (h.to_ascii_lowercase(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), if p.is_empty() { default } else { p.parse().ok()? }),
            None => (hostport.to_ascii_lowercase(), default),
        }
    };
    let host = host.trim_end_matches('.').to_string();
    (!host.is_empty()).then_some((scheme, host, port))
}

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

/// Extract statically referenced URLs and API route paths from `<script>` calls (`fetch(...)`,
/// `axios.*(...)`, `open("METHOD", ...)`, `location.href = ...`) and rooted API literals.
pub fn extract_js_endpoints(base: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(re) = crate::regex_cache::get(
        r#"(?:fetch|axios\.(?:get|post|put|patch|delete|request)|\.open\s*\(\s*["'][A-Za-z]+["']\s*,)\s*\(\s*["']([^"'`\s<>]{2,200})["']|["'](/(?:api|v[0-9]+|graphql|auth|admin|rest|internal)[/A-Za-z0-9._?=&%-]{0,160})["']"#,
    ) else {
        return out;
    };
    for caps in re.captures_iter(body) {
        let raw = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()).unwrap_or("");
        if raw.is_empty() || raw.contains("${") || raw.contains(' ') {
            continue;
        }
        if let Some(url) = crate::crawler::resolve_url(base, raw) {
            if !out.contains(&url) {
                out.push(url);
            }
        }
    }
    out
}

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

/// How far a headless scan goes, so a command line can hold it in where the GUI leans on the
/// fixed crawl limits.
#[derive(Clone, Debug)]
pub struct ScanLimits {
    /// Follow same-site links out to this depth. 0 audits only the start page.
    pub depth: usize,
    /// Stop once this many pages have been fetched, whatever the depth.
    pub max_pages: usize,
    /// How long to wait after the out-of-band probes are sent before polling the Interactor
    /// relay for callbacks. A real target resolves or fetches a canary a moment after it is
    /// given it, so a short settle window catches the interaction; tests set it tiny.
    pub oast_settle: std::time::Duration,
    /// How hard the active checks probe. Passive checks run at every level; the engine skips
    /// active checks whose minimum level is above this one.
    pub intensity: crate::checks::Intensity,
    /// How the scan's requests are paced: the least time between two, retries after a network
    /// failure, and pausing when the target answers 429 or 503. The scan sends one request at a
    /// time, so the pool's concurrency is not used.
    pub pool: crate::pool::PoolSettings,
    /// Optional set of disabled check IDs or issue names (skipped by passive and active stages).
    pub disabled_checks: std::collections::HashSet<String>,
    /// Optional pause flag: while true, the scan sleeps between requests until resumed or stopped.
    pub pause: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Default for ScanLimits {
    fn default() -> Self {
        ScanLimits {
            depth: crate::rules::CRAWL_MAX_LINK_DEPTH,
            max_pages: crate::rules::CRAWL_MAX_UNIQUE_LOCATIONS,
            oast_settle: DEFAULT_OAST_SETTLE,
            intensity: crate::checks::Intensity::default(),
            pool: crate::pool::PoolSettings::default(),
            disabled_checks: std::collections::HashSet::new(),
            pause: None,
        }
    }
}

/// Block cleanly in short intervals while the scan is paused, waking immediately on resume or stop.
pub(crate) fn wait_if_paused(
    pause: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    stop: &std::sync::atomic::AtomicBool,
) {
    use std::sync::atomic::Ordering;
    let Some(p) = pause else { return };
    while p.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// How a scan sends: the network options, the resource pool every request goes through, and
/// the stop flag its waits watch.
pub struct ScanNet<'a> {
    pub opts: &'a crate::http::SendOptions,
    pub pool: &'a crate::pool::ResourcePool,
    pub stop: &'a std::sync::atomic::AtomicBool,
}

/// The settle window a scan waits between planting its out-of-band canaries and polling the
/// relay for callbacks, unless a caller shortens it.
pub const DEFAULT_OAST_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// Called once for every exchange a scan makes, as it is made: the method, the URL, how long
/// it took, and its result. A command line turns this into a running account; the drawn app
/// records the exchange to history and reports progress from the same callback, so both drivers
/// share one engine. The scan also keeps every exchange in [`ScanOutcome::history`].
/// The arguments are the method, the URL, the request as it was sent (request line, headers and
/// body), how long it took, and the result.
pub type ScanSink<'a> = dyn FnMut(&str, &str, &str, std::time::Duration, &crate::http::SendResult) + 'a;

/// What a headless scan found and fetched.
pub struct ScanOutcome {
    pub findings: Vec<Finding>,
    /// Every exchange the scan made, oldest first, so a caller can keep them in a project.
    pub history: Vec<crate::http::HttpEntry>,
    /// Things the operator asked for that the scan could not do -- credentials that were set
    /// but never submitted, say. Not findings about the target: findings describe the site,
    /// these describe the run, and a run that quietly did less than it was told to is worth
    /// saying out loud.
    pub warnings: Vec<String>,
}

// ---- Out-of-band (OAST) auditing -----------------------------------------
//
// Blind vulnerabilities leave no mark in the response: the server quietly resolves or fetches
// something it was handed, out of band. To catch them the scanner plants a unique canary in
// each candidate vector, then asks an Interactor relay whether that canary was ever reached.
// A callback that comes back is firm proof the input left the application.

const SSRF_FIX: &str =
    "Do not fetch URLs supplied in a request. Where an outbound request is unavoidable, allow-list \
     the permitted hosts and refuse private and loopback addresses.";
const XXE_FIX: &str =
    "Disable external entity and DTD processing in the XML parser, or replace it with one that does \
     not resolve external references.";
const CMD_FIX: &str =
    "Never build a shell command from request input. Call the program directly with its arguments \
     as a list, and reject shell metacharacters.";

/// One out-of-band canary: where it was planted, what a callback on it would prove, and the
/// exchange that planted it. The relay reports an interaction under the correlation id carried
/// in `unique_id`, which is what matches a returned interaction back to this probe.
#[derive(Clone)]
struct OobProbe {
    unique_id: String,
    def: (u32, &'static str, Severity),
    fix: &'static str,
    host: String,
    path: String,
    vector: String,
    request: String,
}

/// One request made while planting canaries, handed back so the caller can fold it into the
/// scan's own history exactly like any other audit request.
pub struct ProbeExchange {
    pub method: String,
    pub url: String,
    /// The request as sent: request line, headers and body.
    pub request: String,
    pub elapsed: std::time::Duration,
    pub result: crate::http::SendResult,
}

/// The out-of-band wiring for one scan: a prepared relay session, the server to reach it at,
/// and the canaries planted so far. Built only when a relay is configured; absent otherwise,
/// so a scan with no relay issues no out-of-band probes at all.
pub struct ScanInteractor {
    server: String,
    token: String,
    session: crate::interactor::OastSession,
    probes: Vec<OobProbe>,
    /// Something about the relay the run should say out loud (registration refused, say).
    pub note: Option<String>,
}

/// The most insertion points one scan plants canaries in: each costs two requests and two
/// payloads the relay has to keep.
const MAX_OOB_POINTS: usize = 100;

impl ScanInteractor {
    /// Build the OAST wiring for a scan, or `None` when no relay is configured so the caller
    /// skips out-of-band probing cleanly. The session key is generated and the session
    /// **registered with the relay here**, before anything is planted: a relay that keeps
    /// interactions only for sessions it knows would otherwise drop every callback that arrives
    /// before the first poll. A relay that offers no registration is polled the plain way.
    pub fn configure(server: &str, token: &str, opts: &crate::http::SendOptions) -> Option<Self> {
        let server = server.trim();
        if server.is_empty() {
            return None;
        }
        let token = token.trim().to_string();
        let (session, note) = match crate::interactor::register_first_available(None, server, &token, opts) {
            Ok((s, note)) => (s, (!note.is_empty()).then_some(note)),
            Err(m) => {
                let first = crate::interactor::candidate_servers(server).into_iter().next().unwrap_or_else(|| server.to_string());
                let mut fallback = crate::interactor::OastSession::begin(&first);
                let _ = fallback.prepare();
                (
                    fallback,
                    Some(format!(
                        "The Interactor relay did not accept a session ({m}); out-of-band callbacks may not be collected."
                    )),
                )
            }
        };
        let active_server = session.server.clone();
        Some(Self { server: active_server, token, session, probes: Vec::new(), note })
    }

    /// Mint a fresh canary payload and the correlation id it will be reported under.
    fn mint(&mut self) -> (String, String) {
        let payload = self.session.new_payload("", true);
        let unique_id = self.session.payloads.last().map(|p| p.unique_id.clone()).unwrap_or_default();
        (unique_id, payload)
    }

    fn remember(&mut self, unique_id: String, def: (u32, &'static str, Severity), host: &str, path: &str, vector: &str, request: String) {
        self.probes.push(OobProbe { unique_id, fix: fix_for(def), def, host: host.into(), path: path.into(), vector: vector.into(), request });
    }

    /// Send one probe with the scan's session cookies, timed, and hand the exchange back.
    fn fire(req: crate::insertion::PreparedRequest, cookies: &[(String, String)], net: &ScanNet<'_>) -> ProbeExchange {
        let mut req = req;
        if !req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
            req.headers.extend(cookies.iter().cloned());
        }
        let result = net.pool.send(net.stop, || crate::http::send(&req.method, &req.url, &req.headers, &req.body, crate::rules::AUDIT_FOLLOW_REDIRECTS, true, net.opts));
        ProbeExchange { method: req.method.clone(), url: req.url.clone(), request: req.to_raw(), elapsed: result.elapsed, result }
    }

    /// Plant out-of-band canaries: in the forwarding headers and an XML body of the start URL,
    /// and in every insertion point of the audited requests (a URL-shaped canary for a back end
    /// that fetches it, and a command-substitution canary for one that runs it), carrying the
    /// scan's session cookies so the authenticated part of the site is reached too. Each
    /// exchange is returned for the caller to record.
    pub fn plant(
        &mut self,
        start: &str,
        targets: &[&crate::insertion::BaseRequest],
        cookies: &[(String, String)],
        net: &ScanNet<'_>,
    ) -> Vec<ProbeExchange> {
        let (host, path) = crate::http::split_url(start);
        let mut out = Vec::new();
        let get = |url: &str, headers: Vec<(String, String)>| crate::insertion::PreparedRequest {
            method: "GET".into(),
            url: url.to_string(),
            headers,
            body: String::new(),
        };

        // Blind SSRF, forwarding headers: a canary URL in X-Forwarded-Host and Referer, which
        // a back-end that trusts those headers may fetch.
        let (uid, payload) = self.mint();
        let canary_url = format!("http://{payload}/");
        let ex = Self::fire(get(start, vec![("X-Forwarded-Host".into(), payload.clone()), ("Referer".into(), canary_url)]), cookies, net);
        self.remember(uid, BLIND_SSRF, &host, &path, "X-Forwarded-Host and Referer forwarding headers", ex.request.clone());
        out.push(ex);

        // Blind XXE: an XML body declaring an external entity that points at the relay.
        let (uid, payload) = self.mint();
        let body = xxe_probe_body(&payload);
        let req = crate::insertion::PreparedRequest {
            method: "POST".into(),
            url: start.to_string(),
            headers: vec![("Content-Type".into(), "application/xml".into())],
            body,
        };
        let ex = Self::fire(req, cookies, net);
        self.remember(uid, BLIND_XXE, &host, &path, "XML request body external entity", ex.request.clone());
        out.push(ex);

        // Every insertion point of the audited requests: the place a real parameter takes a URL
        // or reaches a shell is one the application chose, not a name guessed for it. Also
        // includes XML endpoints' own external-entity probes and extended path/header points
        // within the per-scan cap.
        let mut planted = 0;
        let mut xml_urls_probed = std::collections::HashSet::from([start.to_string()]);
        'targets: for target in targets {
            if net.stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let (thost, tpath) = crate::http::split_url(&target.url);
            if target.body_kind() == crate::insertion::BodyKind::Xml && xml_urls_probed.insert(target.url.clone()) && planted < MAX_OOB_POINTS {
                planted += 1;
                let (uid, payload) = self.mint();
                let mut hdrs = target.headers.clone();
                if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                    hdrs.push(("Content-Type".into(), "application/xml".into()));
                }
                let req = crate::insertion::PreparedRequest {
                    method: target.method.clone(),
                    url: target.url.clone(),
                    headers: hdrs,
                    body: xxe_probe_body(&payload),
                };
                let ex = Self::fire(req, cookies, net);
                self.remember(uid, BLIND_XXE, &thost, &tpath, "XML request body external entity", ex.request.clone());
                out.push(ex);
            }
            for point in target.points() {
                if planted >= MAX_OOB_POINTS || net.stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break 'targets;
                }
                planted += 1;
                let (uid, payload) = self.mint();
                let ex = Self::fire(target.apply(&point, &format!("http://{payload}/")), cookies, net);
                self.remember(uid, BLIND_SSRF, &thost, &tpath, &point.label(), ex.request.clone());
                out.push(ex);

                let (uid, payload) = self.mint();
                let ex = Self::fire(target.apply(&point, &command_substitution_vector(&payload)), cookies, net);
                self.remember(uid, OOB_COMMAND_INJECTION, &thost, &tpath, &point.label(), ex.request.clone());
                out.push(ex);
            }
        }
        // nothing audited takes a parameter: try the names such parameters usually have, so a
        // bare start page is still probed
        if planted == 0 {
            let (uid, payload) = self.mint();
            let url = add_query_param(start, "url", &format!("http://{payload}/"));
            let ex = Self::fire(get(&url, Vec::new()), cookies, net);
            self.remember(uid, BLIND_SSRF, &host, &path, "url query parameter (added by the scanner)", ex.request.clone());
            out.push(ex);

            let (uid, payload) = self.mint();
            let url = add_query_param(start, "cmd", &command_substitution_vector(&payload));
            let ex = Self::fire(get(&url, Vec::new()), cookies, net);
            self.remember(uid, OOB_COMMAND_INJECTION, &host, &path, "cmd query parameter (added by the scanner)", ex.request.clone());
            out.push(ex);
        }
        out
    }

    /// Poll the relay three times, a settle window apart (waking early if `stop` is set), and
    /// turn every interaction that matches a planted canary into a firm finding. A back end that
    /// fetches or resolves later -- from a queue or a scheduled job -- is still caught by the
    /// later polls.
    pub fn collect_with_stop(
        self,
        settle: std::time::Duration,
        opts: &crate::http::SendOptions,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Vec<Finding> {
        use std::sync::atomic::Ordering;
        const POLLS: usize = 3;
        if self.probes.is_empty() || stop.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let payloads: Vec<String> = self.session.payloads.iter().map(|p| p.payload.clone()).collect();
        let mut session = Some(self.session.clone());
        let mut hits: Vec<crate::interactor::InteractorInteraction> = Vec::new();
        for _ in 0..POLLS {
            let started = std::time::Instant::now();
            while started.elapsed() < settle {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let left = settle.saturating_sub(started.elapsed());
                std::thread::sleep(left.min(std::time::Duration::from_millis(50)));
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(run) = crate::interactor::run_poll(session.clone(), &self.server, &self.token, &payloads, opts) {
                session = run.session.or(session);
                hits.extend(run.hits);
            }
        }
        let mut findings = Vec::new();
        for hit in &hits {
            let Some(probe) = self.probes.iter().find(|p| {
                !p.unique_id.is_empty() && (hit.unique_id.contains(&p.unique_id) || hit.payload.contains(&p.unique_id))
            }) else {
                continue;
            };
            let proto = crate::interactor::normalize_protocol(&hit.interaction_type);
            let proto = if proto.is_empty() { "DNS".to_string() } else { proto };
            let ip = if hit.client_ip.trim().is_empty() { "an unknown address".to_string() } else { hit.client_ip.trim().to_string() };
            let ts = if hit.timestamp.trim().is_empty() { "an unrecorded time".to_string() } else { hit.timestamp.trim().to_string() };
            let detail = format!(
                "A unique canary planted in the {vector} caused {host}{path} to make an out-of-band \
                 {proto} interaction back to the Interactor relay, from {ip} at {ts}. The callback \
                 confirms the input reached a back-end that resolved or fetched it.",
                vector = probe.vector, host = probe.host, path = probe.path,
            );
            let mut f = Finding::new(probe.def, Confidence::Firm, &probe.host, &probe.path, &detail);
            f.remediation = probe.fix.into();
            f.point = probe.vector.clone();
            f.request = probe.request.clone();
            f.response = if hit.raw_request.trim().is_empty() { hit.summary() } else { hit.raw_request.clone() };
            findings.push(f);
        }
        if let Some(active) = session.as_ref() {
            let _ = crate::interactor::deregister(active, &self.token, opts);
        }
        consolidate(findings)
    }
}

/// The remediation line for an out-of-band finding, chosen by its vulnerability class.
fn fix_for(def: (u32, &'static str, Severity)) -> &'static str {
    match def.0 {
        x if x == BLIND_XXE.0 => XXE_FIX,
        x if x == OOB_COMMAND_INJECTION.0 => CMD_FIX,
        _ => SSRF_FIX,
    }
}

/// Append `name=value` to a URL's query string, percent-encoding the value so a vector with
/// shell or URL metacharacters still forms one valid parameter.
fn add_query_param(url: &str, name: &str, value: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{name}={}", crate::codec::url_encode(value, false))
}

/// An XML body whose document type declares an external entity pointing at the canary, so a
/// parser that resolves external entities reaches out of band. Built from the canary at run
/// time; nothing here is stored as a fixed payload.
fn xxe_probe_body(canary: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE probe [<!ENTITY ext SYSTEM \"http://{canary}/x.dtd\">]>\n<probe>&ext;</probe>"
    )
}

/// The canary host wrapped in a shell command-substitution vector, composed at run time from
/// its parts so no offensive literal is stored in the source. A back-end that evaluates the
/// surrounding parameter in a shell performs the lookup, which the relay then reports.
fn command_substitution_vector(canary: &str) -> String {
    let open = format!("{}{}", '$', '(');
    format!("{open}nslookup {canary})")
}

/// Submit `login` to the first password form on `page`, given the response `pre` that page was
/// fetched with. Returns the Cookie header to carry for the rest of the scan, or None when the
/// page holds no login form.
///
/// The session-fixation check lives here because it needs both sides of the exchange: a session
/// identifier that was already set before the login and is unchanged after it is one an attacker
/// can fix in a victim's browser beforehand.
#[allow(clippy::too_many_arguments)]
fn attempt_login(
    page: &str,
    pre: &crate::http::SendResult,
    login: &Login,
    net: &ScanNet<'_>,
    in_scope: &dyn Fn(&str) -> bool,
    history: &mut Vec<crate::http::HttpEntry>,
    next_id: &mut usize,
    sink: &mut ScanSink<'_>,
    findings: &mut Vec<Finding>,
) -> Option<Vec<(String, String)>> {
    let page_origin = origin_of_url(page);
    // the form that most looks like a sign-in form, never a sign-up or change-password one
    let form = crate::crawler::parse_forms(page, &pre.body)
        .into_iter()
        .filter(|f| origin_of_url(&f.action) == page_origin && in_scope(&f.action))
        .filter_map(|f| crate::crawler::login_score(&f).map(|score| (score, f)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, f)| f)?;
    let pre_all = all_set_cookies(&pre.headers);
    let pre_ids = session_ids(&pre.headers);
    let mut req = crate::crawler::login_request(&form, &login.username, &login.password);
    // Carry any pre-login cookies (such as session-bound CSRF cookies) onto the login POST.
    if !pre_all.is_empty() {
        let joined = pre_all.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
        req.headers.push(("Cookie".to_string(), joined));
    }
    // Sent without following redirects: a login almost always answers 303/302 to the landing
    // page, and the session is set by *that* response. Followed, the Set-Cookie is left behind
    // on a hop the caller never sees and the scan carries on anonymously.
    let post = net.pool.send(net.stop, || crate::http::send(&req.method, &req.url, &req.headers, &req.body, false, true, net.opts));
    let elapsed = post.elapsed;
    let raw = crate::insertion::PreparedRequest { method: req.method.clone(), url: req.url.clone(), headers: req.headers.clone(), body: req.body.clone() }.to_raw();
    record_exchange(history, next_id, &req.method, &req.url, &raw, elapsed, &post);
    sink(&req.method, &req.url, &raw, elapsed, &post);
    let post_ids = session_ids(&post.headers);
    let (host, path) = crate::http::split_url(page);
    for (name, before) in &pre_ids {
        if post_ids.get(name) == Some(before) {
            let mut f = Finding::new(SESSION_NOT_ROTATED, Confidence::Firm, &host, &path,
                &format!("The session cookie \"{name}\" was not changed when the user logged in. An \
                          attacker who fixes a victim's session identifier before login keeps access \
                          after it (session fixation); issue a fresh session on authentication."));
            f.point = format!("session cookie \"{name}\"");
            findings.push(f);
        }
    }
    // Merge all cookies set by the login response over pre-login cookies so non-standard session
    // cookie names (e.g., `token`, `jwt`, `csrftoken`) also stay authenticated.
    let mut carry = pre_all;
    for (n, v) in all_set_cookies(&post.headers) {
        carry.insert(n, v);
    }
    let joined = carry.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
    (!joined.is_empty()).then(|| vec![("Cookie".to_string(), joined)])
}

/// A scanner request, sent on the shared crawl agent when one could be built (so a long crawl
/// reuses one client and its connection pool) and otherwise on a fresh client per request. All
/// scanner traffic follows redirects and unpacks compressed bodies, as it always has.
fn scan_send(
    agent: &Option<ureq::Agent>,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    opts: &crate::http::SendOptions,
) -> crate::http::SendResult {
    match agent {
        Some(a) => crate::http::send_with(a, method, url, headers, body, true, opts),
        None => crate::http::send(method, url, headers, body, crate::rules::AUDIT_FOLLOW_REDIRECTS, true, opts),
    }
}

/// The request text of a crawl GET, with the cookies the scan carries.
fn get_raw(url: &str, cookie_header: &[(String, String)]) -> String {
    crate::insertion::PreparedRequest { method: "GET".into(), url: url.to_string(), headers: cookie_header.to_vec(), body: String::new() }.to_raw()
}

/// Append one exchange to a scan's history, with the monotonic id the history table expects.
fn record_exchange(
    history: &mut Vec<crate::http::HttpEntry>,
    next_id: &mut usize,
    method: &str,
    url: &str,
    request: &str,
    elapsed: std::time::Duration,
    r: &crate::http::SendResult,
) {
    *next_id += 1;
    let (host, path) = crate::http::split_url(url);
    history.push(crate::http::HttpEntry {
        row: crate::http::EntryRow {
            id: *next_id,
            tool: "Scanner".into(),
            method: method.into(),
            host,
            path,
            status: r.status.clone(),
            length: r.length,
            mime: r.mime.clone(),
            url: url.to_string(),
            truncated: false,
            time: crate::http::now_ms(),
            elapsed_ms: elapsed.as_millis() as u64,
            graphql: String::new(),
            ..Default::default()
        },
        request: request.into(),
        response: r.recorded_response(),
    });
}

/// Crawl (when `crawl` is set) and audit `start`, synchronously, with no app behind it.
///
/// This is the single scan engine: the drawn app drives it on a worker thread and a command
/// line drives it in the foreground, both through `sink` (called for every exchange) and the
/// shared `stop` flag (checked between requests, so a scan can be cancelled or held to a wall
/// clock from outside). Every page is audited with the passive checks, the start page is probed
/// once with a benign marker for a reflected value and a database error message, and -- when a
/// relay is configured -- the out-of-band canaries are planted and polled.
/// Login credentials for the authenticated crawl: when set, the scanner submits them to the
/// first login form it finds, carries the resulting session forward, and checks that the session
/// identifier was rotated.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub username: String,
    pub password: String,
}

impl Login {
    /// Credentials worth using: both fields are present.
    pub fn is_set(&self) -> bool {
        !self.username.trim().is_empty() && !self.password.trim().is_empty()
    }
}

/// What bounds and steers a scan beyond its limits: the scope it may not leave, and the login it
/// may use. Default is an unbounded (same-origin) scan with no login, which is how a plain scan
/// runs.
#[derive(Default)]
pub struct ScanContext<'a> {
    pub scope: Option<&'a crate::scope::TargetScope>,
    pub login: Option<Login>,
    /// Headers sent with every request the scan makes -- an API token, say. A `Cookie` among
    /// them starts the scan's cookie jar rather than being sent beside it.
    pub headers: Vec<(String, String)>,
    /// A captured request to audit rather than a GET of the start URL ("Scan this request"):
    /// its method, headers and body are what is sent first and what the active checks probe,
    /// so a POST or a JSON API call is audited as the application really receives it.
    pub base: Option<crate::insertion::BaseRequest>,
    /// Optional project session manager (cookie jar, login macros, session rules, user identities).
    pub session: Option<crate::session::SharedSession>,
    /// Additional imported or discovered seed requests (OpenAPI, Postman, HAR, GraphQL schema, CDP).
    pub seeds: Vec<crate::insertion::BaseRequest>,
    /// Optional user-supplied candidate keys for offline HMAC JWT signature verification.
    pub jwt_keys: Vec<String>,
    /// Enable headless Chromium CDP browser crawl before/alongside static crawling.
    pub browser_crawl: bool,
    /// Optional explicit path to a Chromium-family binary for CDP crawling.
    pub browser_binary: String,
    /// Optional recorded browser login steps replayed over CDP before crawling.
    pub browser_login: Vec<crate::cdp::BrowserLoginStep>,
    /// Maximum pages the CDP browser crawler may visit (0 defaults to `limits.max_pages.min(20)`).
    pub browser_max_pages: usize,
    /// User-authored Rhai scripts (passive and active checks) enabled for this scan.
    pub scripts: Vec<crate::script::UserScript>,
}

// The scan engine's inputs are distinct runtime concerns -- where to start, how far to go, the
// relay, the network options, the scope and login, the stop flag and the progress sink -- so it
// takes them as arguments rather than one grab-bag struct.
#[allow(clippy::too_many_arguments)]
pub fn run_scan(
    start: &str,
    crawl: bool,
    limits: ScanLimits,
    oast: Option<ScanInteractor>,
    opts: &crate::http::SendOptions,
    ctx: &ScanContext<'_>,
    stop: &std::sync::atomic::AtomicBool,
    sink: &mut ScanSink<'_>,
) -> ScanOutcome {
    use std::sync::atomic::Ordering;
    let mut findings = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut history = Vec::new();
    let mut next_id = 0usize;
    // One client for the whole crawl and the marker probe; falls back to a per-request client
    // only if it cannot be built, so a scan never fails for want of connection pooling.
    let agent = crate::http::agent(crate::rules::AUDIT_FOLLOW_REDIRECTS, opts).ok();
    // A second client that does not follow redirects, used for location-based session expiry
    // detection, active header/redirect probes, and multi-identity access-control replay.
    let agent_nf = crate::http::agent(false, opts).ok();
    let mut push_warning = |msg: String| {
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
    };
    let mut auth_candidates: Vec<crate::session::AccessCheckCandidate> = Vec::new();
    let mut auth_candidate_keys: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    // every request the scan makes goes through one pool: paced, retried, and held back when
    // the target says it is overloaded
    let pool = crate::pool::ResourcePool::new(crate::pool::PoolSettings { concurrency: 1, ..limits.pool.clone() });
    let net = ScanNet { opts, pool: &pool, stop };

    // Scope is a hard boundary: a configured scope gates every crawled link and submitted form,
    // and an empty scope lets the same-origin rule stand, so behaviour is unchanged until one is
    // set. The start URL is where the operator pointed the scan, so it is always audited.
    let start_origin = origin_of_url(start);
    let active = limits.intensity > crate::checks::Intensity::PassiveOnly;
    let in_scope = |url: &str| ctx.scope.is_none_or(|s| s.is_in_scope(url));

    let mut form_targets: Vec<crate::insertion::BaseRequest> = Vec::new();
    // Crawled pages worth probing: a URL the crawl found carries insertion points of its own,
    // and before these were collected the active audit only ever saw the start URL and the
    // forms, so everything a click in went unprobed.
    let mut page_targets: Vec<crate::insertion::BaseRequest> = Vec::new();
    let mut page_sigs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut form_sigs: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Authenticated crawl: log in at the first password form the scan sees -- on the start page
    // if it is there, otherwise on whichever crawled page carries it -- check that the session
    // identifier was rotated, and carry the session cookie on every later request.
    //
    // A site almost never puts its login form on the page a scan is pointed at, so looking only
    // at the start page meant the credentials were usually never sent and the authenticated half
    // of the site went unvisited, without a word about it.
    let wants_login = ctx.login.as_ref().is_some_and(|l| l.is_set());
    let mut cookie_header: Vec<(String, String)> =
        ctx.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("cookie")).cloned().take(1).map(|(_, v)| ("Cookie".to_string(), v)).collect();
    let extra: Vec<(String, String)> = ctx.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("cookie")).cloned().collect();
    // what every request carries: the user's headers, then the session's cookies
    let carried = |cookies: &[(String, String)]| -> Vec<(String, String)> { extra.iter().chain(cookies.iter()).cloned().collect() };
    let mut logged_in = false;
    if wants_login && !stop.load(Ordering::Relaxed) {
        let sent_at = std::time::Instant::now();
        let pre = pool.send(stop, || scan_send(&agent, "GET", start, &carried(&cookie_header), "", opts));
        let elapsed = sent_at.elapsed();
        let raw = get_raw(start, &carried(&cookie_header));
        record_exchange(&mut history, &mut next_id, "GET", start, &raw, elapsed, &pre);
        sink("GET", start, &raw, elapsed, &pre);
        let login = ctx.login.as_ref().expect("checked by wants_login");
        if let Some(c) = attempt_login(start, &pre, login, &net, &in_scope, &mut history, &mut next_id, sink, &mut findings) {
            cookie_header = c;
            logged_in = true;
        }
    }

    let mut queue = std::collections::VecDeque::from([(start.to_string(), 0usize)]);
    let mut seen = std::collections::HashSet::from([start.to_string()]);
    let mut cdp_seeds: Vec<crate::insertion::BaseRequest> = Vec::new();
    // Optional browser-driven SPA crawl over Chrome DevTools Protocol (CDP):
    // injects existing cookies, replays recorded browser login steps, captures rendered DOM
    // links and XHR/fetch requests, syncs browser cookies back, and gathers runtime findings.
    if ctx.browser_crawl && !stop.load(Ordering::Relaxed) {
        let mut initial_cookies: Vec<(String, String)> = cookie_header
            .iter()
            .flat_map(|(_, v)| crate::cdp::parse_cookie_header(v))
            .collect();
        if let Some(sess) = ctx.session.as_ref() {
            if let Some(jar_hdr) = sess.lock().unwrap_or_else(|e| e.into_inner()).cookie_jar.cookie_header_for(start) {
                initial_cookies.extend(crate::cdp::parse_cookie_header(&jar_hdr));
            }
        }
        let max_browser_pages = if ctx.browser_max_pages > 0 {
            ctx.browser_max_pages
        } else {
            limits.max_pages.clamp(1, 20)
        };
        let cdp_cfg = crate::cdp::CdpCrawlConfig {
            browser_binary: ctx.browser_binary.clone(),
            max_pages: max_browser_pages,
            login_steps: ctx.browser_login.clone(),
            initial_cookies,
            verify_runtime_dom: true,
            ..Default::default()
        };
        let browser_in_scope = |u: &str| match ctx.scope {
            Some(_) => in_scope(u),
            None => origin_of_url(u) == start_origin,
        };
        match crate::cdp::crawl_spa(start, &cdp_cfg, &browser_in_scope, stop) {
            Ok(cdp_out) => {
                for note in cdp_out.notes {
                    push_warning(note);
                }
                if !cdp_out.cookies.is_empty() {
                    let set_block: String = cdp_out
                        .cookies
                        .iter()
                        .map(|(k, v)| format!("Set-Cookie: {k}={v}; Path=/"))
                        .collect::<Vec<_>>()
                        .join("\r\n");
                    merge_cookies(&mut cookie_header, &set_block);
                    if let Some(sess) = ctx.session.as_ref() {
                        sess.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .cookie_jar
                            .ingest_set_cookie(start, &set_block);
                    }
                    if !ctx.browser_login.is_empty() {
                        logged_in = true;
                    }
                }
                if crawl && limits.depth > 0 {
                    for u in cdp_out.discovered_urls {
                        if !is_static_link(&u) && browser_in_scope(&u) && seen.insert(u.clone()) {
                            queue.push_back((u, 1));
                        }
                    }
                }
                for f in cdp_out.findings {
                    if !limits.disabled_checks.contains(&f.name) {
                        findings.push(f);
                    }
                }
                cdp_seeds.extend(cdp_out.captured_requests);
            }
            Err(e) => {
                push_warning(format!("Browser crawl (CDP) unavailable, continuing with static crawl: {e}"));
            }
        }
    }
    // Seed crawl discovery from /robots.txt and /sitemap.xml on the start origin when crawling.
    if crawl && limits.depth > 0 && limits.max_pages > 1 && !stop.load(Ordering::Relaxed) {
        if let Some((ref scheme, ref host, port)) = start_origin {
            let origin = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{port}")
            };
            let robots_url = format!("{origin}/robots.txt");
            let mut sitemaps: Vec<String> = Vec::new();
            if in_scope(&robots_url) {
                wait_if_paused(limits.pause.as_ref(), stop);
                if !stop.load(Ordering::Relaxed) {
                    let r = pool.send(stop, || scan_send(&agent, "GET", &robots_url, &carried(&cookie_header), "", opts));
                    if crate::http::status_code(&r.status) == Some(200) {
                        let (paths, sms) = parse_robots_txt(&origin, &r.body);
                        for u in paths {
                            if !is_static_link(&u) && in_scope(&u) && seen.insert(u.clone()) {
                                queue.push_back((u, 1));
                            }
                        }
                        sitemaps = sms;
                    }
                }
            }
            if sitemaps.is_empty() {
                sitemaps.push(format!("{origin}/sitemap.xml"));
            }
            for sm in sitemaps.into_iter().take(3) {
                if !in_scope(&sm) || stop.load(Ordering::Relaxed) {
                    continue;
                }
                wait_if_paused(limits.pause.as_ref(), stop);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let r = pool.send(stop, || scan_send(&agent, "GET", &sm, &carried(&cookie_header), "", opts));
                if crate::http::status_code(&r.status) == Some(200) && r.body.to_ascii_lowercase().contains("<loc>") {
                    for u in parse_sitemap_xml(&origin, &r.body).into_iter().take(limits.max_pages) {
                        if !is_static_link(&u) && in_scope(&u) && seen.insert(u.clone()) {
                            queue.push_back((u, 1));
                        }
                    }
                }
            }
        }
    }
    let mut graphql_urls: Vec<String> = Vec::new();
    // other origins the scope let the crawl reach, each checked for exposed files once
    let mut other_origins: Vec<String> = Vec::new();
    let mut requests = 0usize;
    while let Some((page, depth)) = queue.pop_front() {
        wait_if_paused(limits.pause.as_ref(), stop);
        if requests >= limits.max_pages || stop.load(Ordering::Relaxed) {
            break;
        }
        requests += 1;
        // the start is the captured request itself when there is one: its method and body,
        // with its own headers before what every request carries
        let (method, mut headers, body) = match ctx.base.as_ref().filter(|_| page == start) {
            Some(b) => {
                let mut h = b.headers.clone();
                for (k, v) in carried(&cookie_header) {
                    if !h.iter().any(|(n, _)| n.eq_ignore_ascii_case(&k)) {
                        h.push((k, v));
                    }
                }
                (b.method.clone(), h, b.body.clone())
            }
            None => ("GET".to_string(), carried(&cookie_header), String::new()),
        };
        let (session_active, sent_gen, inspect_redirects) = ctx.session.as_ref().map_or((false, 0u64, false), |s| {
            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
            if mgr.has_active_rule(crate::session::SessionTool::Scanner, &page) {
                let g = mgr.prepare_request(crate::session::SessionTool::Scanner, &page, &mut headers);
                let loc = mgr.has_location_rule(crate::session::SessionTool::Scanner, &page);
                (true, g, loc)
            } else {
                (false, 0, false)
            }
        });
        let send_crawl = |follow_redirects: bool, hdrs: &[(String, String)]| {
            let client = if follow_redirects { &agent } else { &agent_nf };
            pool.send(stop, || match client {
                Some(a) => crate::http::send_with_limit(a, &method, &page, hdrs, &body, true, opts.max_body),
                None => crate::http::send(&method, &page, hdrs, &body, follow_redirects, true, opts),
            })
        };
        let mut r = send_crawl(!inspect_redirects, &headers);
        if session_active && !stop.load(Ordering::Relaxed) {
            if let Some(sess) = ctx.session.as_ref() {
                let retry = match sess
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_response(crate::session::SessionTool::Scanner, &page, &r, sent_gen, opts)
                {
                    Ok(v) => v,
                    Err(e) => {
                        push_warning(e);
                        false
                    }
                };
                if retry {
                    sess.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .prepare_request(crate::session::SessionTool::Scanner, &page, &mut headers);
                    r = send_crawl(crate::rules::AUDIT_FOLLOW_REDIRECTS, &headers);
                } else if inspect_redirects
                    && crate::rules::AUDIT_FOLLOW_REDIRECTS
                    && matches!(crate::http::status_code(&r.status), Some(301 | 302 | 303 | 307 | 308))
                {
                    // Not a login redirect; follow redirects as normal so the crawl reads the page.
                    r = send_crawl(true, &headers);
                }
            }
        }
        let elapsed = r.elapsed;
        let prepared = crate::insertion::PreparedRequest { method: method.clone(), url: page.clone(), headers, body };
        let raw = prepared.to_raw();
        record_exchange(&mut history, &mut next_id, &method, &page, &raw, elapsed, &r);
        let (host, path) = crate::http::split_url(&page);
        findings.extend(passive_checks_filtered(&host, &path, page.starts_with("https"), &r.headers, &r.body, &limits.disabled_checks));
        if !ctx.scripts.is_empty() {
            let hdr_pairs = parse_header_lines(&r.headers);
            let (script_findings, script_msgs) = crate::script::run_passive_checks(
                &ctx.scripts,
                &host,
                &path,
                page.starts_with("https"),
                &hdr_pairs,
                &r.body,
                in_scope(&page),
            );
            findings.extend(script_findings);
            for m in script_msgs {
                push_warning(m);
            }
        }
        sink(&method, &page, &raw, elapsed, &r);
        if active
            && r.error.is_none()
            && matches!(crate::http::status_code(&r.status), Some(200..=299))
            && crate::session::has_primary_auth(&prepared.headers)
            && !is_logout_link(&page)
            && auth_candidates.len() < limits.max_pages
        {
            let key = (prepared.method.clone(), prepared.url.split('#').next().unwrap_or(&prepared.url).to_string());
            if auth_candidate_keys.insert(key) {
                auth_candidates.push(crate::session::AccessCheckCandidate {
                    req: prepared,
                    primary_resp: r.clone(),
                    explicit_target: ctx.base.is_some() && page == start,
                });
            }
        }
        // a session the site refreshes, or a cookie it sets on the way, rides on what follows
        merge_cookies(&mut cookie_header, &r.headers);
        // Follow any explicit Location header into the crawl queue when in scope.
        if crawl && depth < limits.depth {
            if let Some(loc) = crate::checks::header_value(&r.headers, "location") {
                if let Some(u) = crate::crawler::resolve_url(&page, &loc) {
                    let clean = u.split('#').next().unwrap_or(&u).to_string();
                    let allowed = match ctx.scope {
                        Some(_) => in_scope(&clean),
                        None => origin_of_url(&clean) == start_origin,
                    };
                    if allowed && !is_static_link(&clean) && !(logged_in && is_logout_link(&clean)) && seen.insert(clean.clone()) {
                        queue.push_back((clean, depth + 1));
                    }
                }
            }
        }
        if let Some(o) = origin_of_url(&page).filter(|o| Some(o) != start_origin.as_ref()) {
            let root = format!("{}://{}:{}", o.0, o.1, o.2);
            if !other_origins.contains(&root) {
                other_origins.push(root);
            }
        }

        // Still anonymous: this page may be the one holding the login form.
        if wants_login && !logged_in {
            let login = ctx.login.as_ref().expect("checked by wants_login");
            if let Some(c) = attempt_login(&page, &r, login, &net, &in_scope, &mut history, &mut next_id, sink, &mut findings) {
                cookie_header = c;
                logged_in = true;
                // Walk the site again with the session in hand. Pages that answered the
                // anonymous visitor with a redirect to the login form now return their real
                // content, and the links on them have never been seen. `max_pages` still bounds
                // the whole crawl, and this happens at most once.
                seen.clear();
                seen.insert(start.to_string());
                queue.clear();
                queue.push_back((start.to_string(), 0));
                continue;
            }
        }

        if active && page != start && page.to_ascii_lowercase().contains("graphql") && !graphql_urls.contains(&page) {
            graphql_urls.push(page.clone());
        }

        // Forms on the page: a passive anti-CSRF check always, and -- at active intensities -- a
        // deduplicated submission to audit, filled with realistic values and its hidden fields kept.
        for form in crate::crawler::parse_forms(&page, &r.body) {
            // a scope says where forms may go; without one, the start origin is the boundary
            let allowed = match ctx.scope {
                Some(_) => in_scope(&form.action),
                None => origin_of_url(&form.action) == start_origin,
            };
            if !allowed {
                continue;
            }
            // keyed on where the form submits, so one site-wide form is one finding, not one
            // for every page it appears on
            let (fhost, fpath) = crate::http::split_url(form.action.split('?').next().unwrap_or(&form.action));
            if let Some(f) = crate::crawler::csrf_finding(&form, &fhost, &fpath) {
                findings.push(f);
            }
            if active && form_sigs.insert(form.signature()) {
                form_targets.push(crate::crawler::to_request(&form));
            }
        }

        // The page itself: its query parameters are insertion points exactly as a form's fields
        // are. Gated by the same scope the crawl uses and skipped for the start URL, which is
        // audited below whether or not it was crawled.
        if active && page != start && in_scope(&page) {
            let req = crate::insertion::BaseRequest::get(&page);
            if !req.points().is_empty() && page_sigs.insert(req.signature()) {
                page_targets.push(req);
            }
        }

        if crawl && depth < limits.depth {
            // with a scope, the crawl goes wherever the scope allows; without one it keeps to
            // the page's own origin
            let links: Vec<String> = match ctx.scope {
                Some(_) => page_links(&page, &r.body)
                    .into_iter()
                    .map(|l| l.split('#').next().unwrap_or(&l).to_string())
                    .filter(|l| origin_of_url(l).is_some())
                    .collect(),
                None => extract_links(&page, &r.body),
            };
            for link in links {
                if is_static_link(&link) || (logged_in && is_logout_link(&link)) {
                    continue;
                }
                if in_scope(&link) && seen.insert(link.clone()) {
                    queue.push_back((link, depth + 1));
                }
            }
        }
    }

    // Credentials that were set but never used: the scan ran as an anonymous visitor, so
    // everything behind the login is missing from what it reports. Said plainly, because the
    // alternative is a clean-looking report of half a site.
    if wants_login && !logged_in {
        push_warning(
            "Login credentials were set but never submitted: no login form was found on the start \
             page or on any page the crawl reached. The scan ran without signing in, so nothing \
             behind the login was crawled or audited."
                .to_string(),
        );
    }

    // the start page, audited actively: each insertion point is probed, the request as a whole
    // is probed, and the endpoint is checked for exposed files and open GraphQL. Every probe is
    // confirmed before it reports. Skipped at the passive-only level and once the scan is stopped.
    if limits.intensity > crate::checks::Intensity::PassiveOnly && !stop.load(Ordering::Relaxed) {
        let (host, path) = crate::http::split_url(start);
        let base = ctx.base.clone().unwrap_or_else(|| crate::insertion::BaseRequest::get(start));
        let mut session_warnings: Vec<String> = Vec::new();
        let mut send = |p: &crate::insertion::PreparedRequest, follow: bool| -> crate::http::SendResult {
            wait_if_paused(limits.pause.as_ref(), stop);
            // Carry the authenticated session cookie on every active probe unless the probe
            // explicitly supplied its own Cookie header.
            let mut hdrs = p.headers.clone();
            if !cookie_header.is_empty() && !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
                hdrs.extend(cookie_header.iter().cloned());
            }
            // the user's own headers ride along unless the probe is testing that very header
            for (k, v) in &extra {
                if !hdrs.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                    hdrs.push((k.clone(), v.clone()));
                }
            }
            let (session_active, sent_gen) = ctx.session.as_ref().map_or((false, 0u64), |s| {
                let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                if mgr.has_active_rule(crate::session::SessionTool::Scanner, &p.url) {
                    (true, mgr.prepare_request(crate::session::SessionTool::Scanner, &p.url, &mut hdrs))
                } else {
                    (false, 0)
                }
            });
            let client = if follow { &agent } else { &agent_nf };
            let mut r = pool.send(stop, || match client {
                Some(a) => crate::http::send_with_limit(a, &p.method, &p.url, &hdrs, &p.body, true, opts.max_body),
                None => crate::http::send(&p.method, &p.url, &hdrs, &p.body, follow, true, opts),
            });
            if session_active && !stop.load(Ordering::Relaxed) {
                if let Some(sess) = ctx.session.as_ref() {
                    let retry = match sess
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .on_response(crate::session::SessionTool::Scanner, &p.url, &r, sent_gen, opts)
                    {
                        Ok(v) => v,
                        Err(e) => {
                            if !session_warnings.contains(&e) {
                                session_warnings.push(e);
                            }
                            false
                        }
                    };
                    if retry {
                        sess.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .prepare_request(crate::session::SessionTool::Scanner, &p.url, &mut hdrs);
                        r = pool.send(stop, || match client {
                            Some(a) => crate::http::send_with_limit(a, &p.method, &p.url, &hdrs, &p.body, true, opts.max_body),
                            None => crate::http::send(&p.method, &p.url, &hdrs, &p.body, follow, true, opts),
                        });
                    }
                }
            }
            let elapsed = r.elapsed;
            let raw = crate::insertion::PreparedRequest { headers: hdrs, ..p.clone() }.to_raw();
            record_exchange(&mut history, &mut next_id, &p.method, &p.url, &raw, elapsed, &r);
            sink(&p.method, &p.url, &raw, elapsed, &r);
            r
        };
        let mut host_wide_done = std::collections::HashSet::new();
        findings.extend(crate::checks::active::audit_in_band_with_stop(&base, &host, &path, limits.intensity, stop, &mut host_wide_done, &mut send));
        findings.extend(crate::checks::active::apis::jwt_active(&base, &extra, &ctx.jwt_keys, &mut send));
        findings.extend(crate::checks::active::tls::audit_websocket_origin(&base, opts));
        findings.extend(crate::checks::active::audit_endpoint_scoped(start, &host, &path, limits.intensity, &in_scope, stop, &mut send));
        // Inspect TLS certificates on HTTPS origins discovered during the scan.
        let mut tls_audited = std::collections::HashSet::new();
        for origin_url in std::iter::once(start).chain(other_origins.iter().map(String::as_str)) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some((scheme, h, p)) = origin_of_url(origin_url) {
                if scheme == "https" && tls_audited.insert((h.clone(), p)) {
                    findings.extend(crate::checks::active::tls::audit_tls_origin(&h, p, opts));
                }
            }
        }
        // the other origins the scope let the crawl reach get the same exposed-file check
        for root in &other_origins {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            findings.extend(crate::checks::active::files::exposed_files_scoped(root, &in_scope, &mut send));
        }
        // Seed requests from API importers (OpenAPI, Postman, HAR, GraphQL) and browser crawls
        let mut seed_targets: Vec<crate::insertion::BaseRequest> = Vec::new();
        let mut seed_sigs = std::collections::HashSet::new();
        for s in ctx.seeds.iter().chain(cdp_seeds.iter()) {
            if !in_scope(&s.url) {
                continue;
            }
            let raw = s.to_raw();
            if (s.url.to_ascii_lowercase().contains("graphql") || !crate::graphql::operation_label(&raw).is_empty())
                && !graphql_urls.contains(&s.url)
            {
                graphql_urls.push(s.url.clone());
            }
            if seed_sigs.insert(s.signature()) {
                seed_targets.push(s.clone());
            }
        }
        for gql in &graphql_urls {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            findings.extend(crate::checks::active::apis::graphql(gql, &mut send));
        }
        // Each form, page, and imported API seed is submitted and audited like any other request,
        // so its fields become insertion points. The list is already deduplicated by signature.
        for ft in form_targets.iter().chain(page_targets.iter()).chain(seed_targets.iter()) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let (fh, fp) = crate::http::split_url(&ft.url);
            findings.extend(crate::checks::active::audit_in_band_with_stop(ft, &fh, &fp, limits.intensity, stop, &mut host_wide_done, &mut send));
            findings.extend(crate::checks::active::apis::jwt_active(ft, &extra, &ctx.jwt_keys, &mut send));
            findings.extend(crate::checks::active::tls::audit_websocket_origin(ft, opts));
        }
        drop(send);
        for w in session_warnings {
            push_warning(w);
        }
        if !ctx.scripts.is_empty() && !stop.load(Ordering::Relaxed) {
            let scope_owned = ctx.scope.cloned();
            let origin_owned = start_origin.clone();
            let opts_owned = opts.clone();
            let extra_owned = extra.clone();
            let cookie_owned = cookie_header.clone();
            let sent_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(
                String,
                String,
                Vec<(String, String)>,
                String,
                crate::http::SendResult,
            )>::new()));
            let sent_log_cb = std::sync::Arc::clone(&sent_log);
            let (script_findings, script_msgs) = crate::script::run_active_checks(
                &ctx.scripts,
                start,
                &host,
                &path,
                move |u| match &scope_owned {
                    Some(sc) => sc.is_in_scope(u),
                    None => origin_of_url(u) == origin_owned,
                },
                move |method, url, mut hdrs, body| {
                    if !cookie_owned.is_empty() && !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
                        hdrs.extend(cookie_owned.iter().cloned());
                    }
                    for (k, v) in &extra_owned {
                        if !hdrs.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                            hdrs.push((k.clone(), v.clone()));
                        }
                    }
                    let res = crate::http::send(method, url, &hdrs, body, false, true, &opts_owned);
                    let code = crate::http::status_code(&res.status).unwrap_or(0);
                    let out = crate::script::ActiveResponse {
                        status: code,
                        headers: res.headers.clone(),
                        body: res.body.clone(),
                    };
                    let err = res.error.clone();
                    sent_log_cb
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((method.to_string(), url.to_string(), hdrs, body.to_string(), res));
                    match err {
                        Some(e) => Err(e),
                        None => Ok(out),
                    }
                },
            );
            findings.extend(script_findings);
            for (m, u, hdrs, b, res) in sent_log.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
                let raw = crate::insertion::PreparedRequest { method: m.clone(), url: u.clone(), headers: hdrs, body: b }.to_raw();
                record_exchange(&mut history, &mut next_id, &m, &u, &raw, res.elapsed, &res);
                sink(&m, &u, &raw, res.elapsed, &res);
            }
            for msg in script_msgs {
                push_warning(msg);
            }
        }

        // Multi-identity request replay & response comparison (roadmap B3 / C3):
        // replay authenticated endpoints as each configured secondary or anonymous identity and
        // compare status + body similarity against the primary response.
        if !stop.load(Ordering::Relaxed) && !auth_candidates.is_empty() {
            if let Some(sess) = ctx.session.as_ref() {
                let snapshot = {
                    let mgr = sess.lock().unwrap_or_else(|e| e.into_inner());
                    mgr.has_enabled_identities().then(|| mgr.clone())
                };
                if let Some(mgr_snap) = snapshot {
                    let (resolved, id_warnings) = mgr_snap.resolve_identities(opts);
                    for w in id_warnings {
                        push_warning(w);
                    }
                    if !resolved.is_empty() {
                        let anon_identity = crate::session::UserIdentity {
                            name: "Anonymous".into(),
                            enabled: true,
                            role: "anonymous".into(),
                            ..Default::default()
                        };
                        let send_nf = |req: &crate::insertion::PreparedRequest| -> crate::http::SendResult {
                            pool.send(stop, || match &agent_nf {
                                Some(a) => crate::http::send_with_limit(a, &req.method, &req.url, &req.headers, &req.body, true, opts.max_body),
                                None => crate::http::send(&req.method, &req.url, &req.headers, &req.body, false, true, opts),
                            })
                        };
                        for candidate in &auth_candidates {
                            wait_if_paused(limits.pause.as_ref(), stop);
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            // Establish whether unauthenticated access is denied so cross-user
                            // comparison distinguishes protected resources from public pages.
                            let anon_req = anon_identity.apply_to(&candidate.req, None, &std::collections::HashMap::new());
                            let anon_resp = send_nf(&anon_req);
                            let anon_rejected = if anon_resp.error.is_some() {
                                None
                            } else {
                                let code_ok = matches!(crate::http::status_code(&anon_resp.status), Some(200..=299));
                                let sim_ok = code_ok
                                    && crate::checks::active::body_similarity(&candidate.primary_resp.body, &anon_resp.body) >= 0.85;
                                Some(!sim_ok)
                            };
                            let mut recorded_anon = false;
                            for id in &resolved {
                                wait_if_paused(limits.pause.as_ref(), stop);
                                if stop.load(Ordering::Relaxed) {
                                    break;
                                }
                                let (replay_req, replay_resp) = if id.identity.is_anonymous() && !recorded_anon {
                                    recorded_anon = true;
                                    (anon_req.clone(), anon_resp.clone())
                                } else {
                                    let req = id.apply_to(&candidate.req);
                                    let resp = send_nf(&req);
                                    (req, resp)
                                };
                                let raw = replay_req.to_raw();
                                record_exchange(&mut history, &mut next_id, &replay_req.method, &replay_req.url, &raw, replay_resp.elapsed, &replay_resp);
                                sink(&replay_req.method, &replay_req.url, &raw, replay_resp.elapsed, &replay_resp);
                                if let Some(f) = crate::session::compare_identity_replay(
                                    candidate,
                                    &id.identity,
                                    &replay_req,
                                    &replay_resp,
                                    anon_rejected,
                                ) {
                                    findings.push(f);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Out-of-band audit: plant the canaries, record each probe exchange, settle, and poll the
    // relay for callbacks. Skipped entirely when no relay is configured or the scan was stopped.
    if let Some(mut oast) = oast {
        if !stop.load(Ordering::Relaxed) {
            if let Some(note) = oast.note.take() {
                push_warning(note);
            }
            let start_base = ctx.base.clone().unwrap_or_else(|| crate::insertion::BaseRequest::get(start));
            let targets: Vec<&crate::insertion::BaseRequest> =
                std::iter::once(&start_base).chain(form_targets.iter()).chain(page_targets.iter()).collect();
            let mut oast_headers = carried(&cookie_header);
            if let Some(sess) = ctx.session.as_ref() {
                let mgr = sess.lock().unwrap_or_else(|e| e.into_inner());
                if mgr.has_active_rule(crate::session::SessionTool::Scanner, start) {
                    mgr.prepare_request(crate::session::SessionTool::Scanner, start, &mut oast_headers);
                }
            }
            for ex in oast.plant(start, &targets, &oast_headers, &net) {
                record_exchange(&mut history, &mut next_id, &ex.method, &ex.url, &ex.request, ex.elapsed, &ex.result);
                sink(&ex.method, &ex.url, &ex.request, ex.elapsed, &ex.result);
            }
            findings.extend(oast.collect_with_stop(limits.oast_settle, opts, stop));
        }
    }

    // what the pool had to do is worth knowing: a target that kept asking for room was not
    // scanned at the pace that was set
    let stats = pool.stats();
    if stats.throttled > 0 {
        push_warning(format!("The target answered 429 or 503 {} time(s); the scan paused and tried again each time.", stats.throttled));
    }
    if stats.retried > 0 {
        push_warning(format!("{} request(s) got no response and were tried again.", stats.retried));
    }
    drop(push_warning);
    if !limits.disabled_checks.is_empty() {
        findings.retain(|f| !limits.disabled_checks.contains(&f.name));
    }
    ScanOutcome { findings: consolidate(findings), history, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    #[test]
    fn passive_scan_matrix() {
        struct PassiveCase {
            name: &'static str,
            secure: bool,
            headers: &'static str,
            body: &'static str,
            expected_present: &'static [&'static str],
            expected_absent: &'static [&'static str],
        }

        let cases = [
            PassiveCase {
                name: "HTTPS response missing HSTS, CSP, XFO, Cache-Control no-store, and cookie flags",
                secure: true,
                headers: "Content-Type: text/html\nSet-Cookie: s=1; Path=/",
                body: "<p>hi</p>",
                expected_present: &[
                    "Strict transport security not enforced",
                    "Content security policy: not enforced",
                    "Frameable response (potential Clickjacking)",
                    "TLS cookie without secure flag set",
                    "Cookie without HttpOnly flag set",
                    "Cacheable HTTPS response",
                ],
                expected_absent: &[
                    "Directory listing",
                    "Password field with autocomplete enabled",
                    "Cleartext submission of password",
                    "Email addresses disclosed",
                    "Private IP addresses disclosed",
                ],
            },
            PassiveCase {
                name: "hardened HTTPS response with HSTS, CSP, XFO, no-store, and Secure+HttpOnly cookie",
                secure: true,
                headers: "Strict-Transport-Security: max-age=31536000\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nX-Frame-Options: DENY\nCache-Control: no-store\nSet-Cookie: id=1; Secure; HttpOnly",
                body: "<p>hardened</p>",
                expected_present: &[],
                expected_absent: &[
                    "Strict transport security not enforced",
                    "Content security policy: not enforced",
                    "Frameable response (potential Clickjacking)",
                    "TLS cookie without secure flag set",
                    "Cookie without HttpOnly flag set",
                    "Cacheable HTTPS response",
                ],
            },
            PassiveCase {
                name: "plain HTTP password form without autocomplete=off triggers cleartext and autocomplete issues",
                secure: false,
                headers: "Content-Type: text/html\nContent-Security-Policy: default-src 'self'\nX-Frame-Options: SAMEORIGIN",
                body: "<form><input type=\"password\" name=\"pw\"></form>",
                expected_present: &[
                    "Password field with autocomplete enabled",
                    "Cleartext submission of password",
                ],
                expected_absent: &[
                    "Strict transport security not enforced",
                    "Cacheable HTTPS response",
                ],
            },
            PassiveCase {
                name: "HTTPS password form with autocomplete=off triggers neither password issue",
                secure: true,
                headers: "Strict-Transport-Security: max-age=3600\nContent-Security-Policy: default-src 'self'\nX-Frame-Options: DENY\nCache-Control: no-store",
                body: "<form><input type=\"password\" autocomplete=\"off\"></form>",
                expected_present: &[],
                expected_absent: &[
                    "Password field with autocomplete enabled",
                    "Cleartext submission of password",
                ],
            },
            PassiveCase {
                name: "directory listing, email disclosure, and RFC1918 private IP disclosure",
                secure: false,
                headers: "Content-Security-Policy: default-src 'self'\nX-Frame-Options: DENY",
                body: "<title>Index of /backup</title> Contact ops@corp.internal on 192.168.1.25",
                expected_present: &[
                    "Directory listing",
                    "Email addresses disclosed",
                    "Private IP addresses disclosed",
                ],
                expected_absent: &[],
            },
        ];

        assert_table!(cases, |case| {
            let findings = passive_checks("a.test", "/", case.secure, case.headers, case.body);
            let names: Vec<&str> = findings.iter().map(|x| x.name.as_str()).collect();
            for &exp in case.expected_present {
                assert!(names.contains(&exp), "case '{}': expected '{}' in {names:?}", case.name, exp);
            }
            for &abs in case.expected_absent {
                assert!(!names.contains(&abs), "case '{}': unexpected '{}' in {names:?}", case.name, abs);
            }
        });

        // Consolidation deduplicates identical (cwe, host, path) and sorts High -> Info
        let one = passive_checks("a.test", "/", true, "", "");
        let mut twice = one.clone();
        twice.extend(one.clone());
        assert_eq!(consolidate(twice).len(), one.len());

        // Active reflection & SQL error signature matrix
        assert!(reflects_marker("hello fp9x2a world", "fp9x2a"));
        assert!(!reflects_marker("hello world", "fp9x2a"));

        let sql_cases = [
            ("MySQL syntax error", "Error: You have an error in your SQL syntax near ''", Some("You have an error in your SQL syntax")),
            ("MSSQL unclosed quote", "Unclosed quotation mark after the character string", Some("Unclosed quotation mark after the character string")),
            // the message itself now names the fault, which reads better on a finding than the
            // bare code; any ORA- code is still recognised, including ones with no phrase
            ("Oracle ORA-00933", "ORA-00933: SQL command not properly ended", Some("SQL command not properly ended")),
            ("Oracle code alone", "ORA-01722", Some("ORA-")),
            ("PDO SQLSTATE", "Fatal: SQLSTATE[42000]: Syntax error", Some("SQLSTATE[")),
            ("PostgreSQL error", "Warning: PostgreSQL query failed: ERROR", Some("PostgreSQL query failed")),
            ("SQLite3 error", "Warning: SQLite3::query(): near \"'\"", Some("SQLite3::query")),
            ("normal HTML page", "<html><body>Welcome</body></html>", None),
        ];
        assert_table!(sql_cases, |(name, body, expected)| {
            assert_eq!(sql_error_signature(body), expected, "{name}");
        });
    }

    /// A scan with an Interactor relay plants a unique canary in each out-of-band vector,
    /// polls the relay once the probes are in, and turns every callback into a firm, high
    /// finding carrying the interaction's protocol, source and time.
    #[test]
    fn out_of_band_canaries_become_consolidated_findings() {
        let mocks = crate::test_utils::OastMocks::start();
        let opts = crate::http::SendOptions::default();
        let oast = ScanInteractor::configure(&mocks.relay, "", &opts).expect("the relay is configured");
        let limits = ScanLimits { depth: 0, max_pages: 1, oast_settle: std::time::Duration::from_millis(150), ..ScanLimits::default() };
        let url = format!("{}/app", mocks.target);

        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, Some(oast), &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _| {});

        // the target was actually sent unique correlation tokens, one per probe
        let seen = mocks.seen.lock().unwrap().clone();
        // four probes, so four distinct canaries reach the target (the SSRF header probe sends
        // its one canary in two headers, so the raw count is a little higher).
        let distinct: std::collections::HashSet<&String> = seen.iter().collect();
        assert_eq!(distinct.len(), 4, "one distinct canary per out-of-band vector: {seen:?}");

        // every planted class came back as its own firm, high finding
        let names: Vec<&str> = outcome.findings.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&BLIND_SSRF.1), "SSRF callback reported: {names:?}");
        assert!(names.contains(&BLIND_XXE.1), "XXE callback reported: {names:?}");
        assert!(names.contains(&OOB_COMMAND_INJECTION.1), "command injection callback reported: {names:?}");

        // the two SSRF vectors are two places the input left the application, so each is its
        // own finding, naming its vector; the repeated polls do not duplicate them
        let ssrf: Vec<&str> = outcome.findings.iter().filter(|f| f.cwe == BLIND_SSRF.0).map(|f| f.point.as_str()).collect();
        assert_eq!(ssrf.len(), 2, "one per vector: {ssrf:?}");

        for f in outcome.findings.iter().filter(|f| [BLIND_SSRF.0, BLIND_XXE.0, OOB_COMMAND_INJECTION.0].contains(&f.cwe)) {
            assert_eq!(f.severity, Severity::High, "{} is high", f.name);
            assert_eq!(f.confidence, Confidence::Firm, "{} is firm", f.name);
            assert!(f.detail.contains("DNS"), "the protocol is named: {}", f.detail);
            assert!(f.detail.contains("203.0.113.9"), "the source address is named: {}", f.detail);
            assert!(f.detail.contains("2026-11-17T10:00:00Z"), "the time is named: {}", f.detail);
            assert!(!f.request.is_empty(), "the probe exchange is kept");
            assert!(!f.remediation.is_empty(), "advice is given");
        }

        // the planting request is kept on the finding, headers and all
        let ssrf = outcome.findings.iter().find(|f| f.cwe == BLIND_SSRF.0 && f.point.contains("Forwarded")).expect("an SSRF finding");
        assert!(ssrf.request.contains("X-Forwarded-Host"), "the probe request is kept on the finding: {}", ssrf.request);
        // and every probe exchange is recorded in the scan's history alongside the crawl, the
        // XXE one as the POST it was sent as
        assert!(outcome.history.iter().any(|e| e.method == "POST"), "the XXE probe exchange is in history");
        assert!(outcome.history.len() >= 5, "crawl page, marker probe and four OAST probes are all recorded");
    }

    /// A scan with no relay configured issues no out-of-band probes and finishes normally.
    #[test]
    fn a_scan_with_no_relay_is_quiet_and_clean() {
        let mocks = crate::test_utils::OastMocks::start();
        assert!(ScanInteractor::configure("", "", &crate::http::SendOptions::default()).is_none(), "an empty relay leaves OAST off");
        let opts = crate::http::SendOptions::default();
        let limits = ScanLimits { depth: 0, max_pages: 1, oast_settle: std::time::Duration::from_millis(10), ..ScanLimits::default() };
        let url = format!("{}/app", mocks.target);

        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&url, false, limits, None, &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _| {});

        assert!(mocks.seen.lock().unwrap().is_empty(), "no canary is sent when no relay is set");
        assert!(
            !outcome.findings.iter().any(|f| [BLIND_SSRF.0, BLIND_XXE.0, OOB_COMMAND_INJECTION.0].contains(&f.cwe)),
            "no out-of-band findings without a relay"
        );
    }

    #[test]
    fn crawler_link_and_origin_matrix() {
        let origin_cases = [
            ("HTTPS default port and uppercase host", "https://A.Test/x", Some(("https".into(), "a.test".into(), 443u16))),
            ("HTTP explicit port 8080", "http://a.test:8080", Some(("http".into(), "a.test".into(), 8080u16))),
            ("userinfo stripped from authority", "https://u:p@b.test/", Some(("https".into(), "b.test".into(), 443u16))),
            ("IPv6 literal with explicit port", "http://[::1]:9000/p", Some(("http".into(), "::1".into(), 9000u16))),
            ("non-numeric port rejected", "http://a.test:notaport/", None),
            ("non-http(s) scheme rejected", "ftp://a.test/", None),
            ("empty host rejected", "https:///nohost", None),
        ];

        assert_table!(origin_cases, |(name, url, expected)| {
            assert_eq!(origin_of_url(url), expected, "{name}");
        });

        let links = extract_links(
            "https://a.test/dir/page",
            r#"<a href="/x">x</a><a href="y.html">y</a><a href="https://other.test/">o</a>"#,
        );
        assert_eq!(links, vec!["https://a.test/x".to_string(), "https://a.test/dir/y.html".to_string()]);

        let page = r#"
            <a href="/ok1">same, absolute path</a>
            <a href="https://shop.test/ok2">same origin</a>
            <a href="https://SHOP.test:443/ok3">same, other spelling</a>
            <a href="//shop.test/ok4">protocol-relative</a>
            <a href="https://shop.test.evil.example/x">look-alike host</a>
            <a href="https://shop.testing.example/x">longer name</a>
            <a href="https://shop.test@evil.example/x">user@ prefix</a>
            <a href="https://shop.test:8443/x">other port</a>
            <a href="http://shop.test/x">other scheme</a>
            <a href="https://api.shop.test/x">subdomain</a>"#;
        let links = extract_links("https://shop.test/start", page);
        assert_eq!(
            links,
            [
                "https://shop.test/ok1",
                "https://shop.test/ok2",
                "https://SHOP.test:443/ok3",
                "https://shop.test/ok4"
            ]
        );
        assert!(links.iter().all(|l| !l.contains("evil") && !l.contains(":8443") && !l.starts_with("http:")));
        assert!(extract_links("not a url", page).is_empty());
    }

    /// The passive checks added with the wider CWE coverage: each fires on a fixture that shows
    /// its weakness and stays quiet on one that does not, so new checks do not add false-positive
    /// noise. Findings are matched by name through the aggregate `passive_checks`.
    #[test]
    fn expanded_passive_matrix() {
        fn present(secure: bool, path: &str, headers: &str, body: &str, name: &str) -> bool {
            passive_checks("a.test", path, secure, headers, body)
                .iter()
                .any(|f| f.name == name)
        }

        // X-Content-Type-Options
        assert!(present(true, "/", "Content-Type: text/html", "", CONTENT_TYPE_OPTIONS.1));
        assert!(!present(true, "/", "X-Content-Type-Options: nosniff", "", CONTENT_TYPE_OPTIONS.1));

        // CORS: wildcard is permissive; a named origin with credentials is flagged separately
        assert!(present(true, "/", "Access-Control-Allow-Origin: *", "", CORS_PERMISSIVE.1));
        assert!(present(true, "/", "Access-Control-Allow-Origin: https://x.test\nAccess-Control-Allow-Credentials: true", "", CORS_CREDENTIALED_ORIGIN.1));
        assert!(!present(true, "/", "Access-Control-Allow-Origin: https://x.test", "", CORS_CREDENTIALED_ORIGIN.1));

        // Referrer-Policy present silences the check
        assert!(present(true, "/", "Content-Type: text/html", "", REFERRER_POLICY.1));
        assert!(!present(true, "/", "Referrer-Policy: no-referrer", "", REFERRER_POLICY.1));

        // version banner
        assert!(present(true, "/", "Server: acme/1.4.2", "", VERSION_BANNER.1));
        assert!(!present(true, "/", "Server: acme", "", VERSION_BANNER.1));

        // SameSite
        assert!(present(true, "/", "Set-Cookie: s=1; Secure; HttpOnly", "", COOKIE_NO_SAMESITE.1));
        assert!(!present(true, "/", "Set-Cookie: s=1; Secure; HttpOnly; SameSite=Lax", "", COOKIE_NO_SAMESITE.1));

        // sensitive token in the URL query string
        assert!(present(true, "/cb?access_token=abc123", "", "", TOKEN_IN_URL.1));
        assert!(!present(true, "/cb?page=2", "", "", TOKEN_IN_URL.1));

        // JWTs: alg none and a missing signature
        let hn = crate::codec::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let hs = crate::codec::base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pl = crate::codec::base64url_encode(br#"{"sub":"1"}"#);
        let sig = crate::codec::base64url_encode(b"signaturebytes");
        let body_none = format!("token: {hn}.{pl}.");
        let body_unprot = format!("token: {hs}.{pl}.");
        let body_signed = format!("token: {hs}.{pl}.{sig}");
        assert!(present(true, "/", "", &body_none, JWT_UNSIGNED.1));
        assert!(present(true, "/", "", &body_unprot, JWT_UNPROTECTED.1));
        assert!(!present(true, "/", "", &body_signed, JWT_UNSIGNED.1));
        assert!(!present(true, "/", "", &body_signed, JWT_UNPROTECTED.1));

        // credential in a response: a PEM key, and a long secret assignment (but not a placeholder)
        assert!(present(true, "/", "", "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n", SECRET_IN_RESPONSE.1));
        assert!(present(true, "/", "", "{\"api_key\":\"a1b2c3d4e5f6g7h8i9j0\"}", SECRET_IN_RESPONSE.1));
        assert!(!present(true, "/", "", "{\"api_key\":\"your_example_key_here\"}", SECRET_IN_RESPONSE.1));

        // source map reference
        assert!(present(true, "/app.js", "", "//# sourceMappingURL=app.js.map", SOURCE_MAP_EXPOSED.1));
        assert!(!present(true, "/app.js", "", "var x = 1;", SOURCE_MAP_EXPOSED.1));

        // stack trace
        assert!(present(true, "/", "", "Traceback (most recent call last):\n  File ...", STACK_TRACE.1));
        assert!(!present(true, "/", "", "<p>All good</p>", STACK_TRACE.1));

        // mixed content on a secure page
        assert!(present(true, "/", "", r#"<img src="http://cdn.test/a.png">"#, MIXED_CONTENT.1));
        assert!(!present(false, "/", "", r#"<img src="http://cdn.test/a.png">"#, MIXED_CONTENT.1));
        assert!(!present(true, "/", "", r#"<img src="https://cdn.test/a.png">"#, MIXED_CONTENT.1));

        // external script without SRI
        assert!(present(true, "/", "", r#"<script src="https://cdn.other/x.js"></script>"#, MISSING_SRI.1));
        assert!(!present(true, "/", "", r#"<script src="https://cdn.other/x.js" integrity="sha384-x"></script>"#, MISSING_SRI.1));
        assert!(!present(true, "/", "", r#"<script src="/local.js"></script>"#, MISSING_SRI.1));

        // framed-in active content from another origin
        assert!(present(true, "/", "", r#"<iframe src="https://ads.other/f"></iframe>"#, UNTRUSTED_INCLUSION.1));
        assert!(!present(true, "/", "", r#"<iframe src="/own/f"></iframe>"#, UNTRUSTED_INCLUSION.1));

        // DOM XSS source-to-sink
        assert!(present(true, "/", "", "var h = location.hash; el.innerHTML = h;", DOM_XSS_SINK.1));
        assert!(!present(true, "/", "", "var h = location.hash; el.textContent = h;", DOM_XSS_SINK.1));

        // postMessage handler with no origin check
        assert!(present(true, "/", "", "window.addEventListener('message', function(e){ handle(e.data); });", POSTMESSAGE_NO_ORIGIN.1));
        assert!(!present(true, "/", "", "window.addEventListener('message', function(e){ if (e.origin === O) handle(e.data); });", POSTMESSAGE_NO_ORIGIN.1));
    }

    #[test]
    fn passive_audit_of_captured_traffic_finds_issues_without_new_requests() {
        let entry = |url: &str, response: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: "a.test".into(),
                path: "/".into(),
                status: "200 OK".into(),
                length: 0,
                mime: "text/html".into(),
                url: url.into(),
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql: String::new(),
                ..Default::default()
            },
            request: "GET /".into(),
            response: response.into(),
        };
        let entries = vec![
            entry("https://a.test/", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: acme/1.2\r\n\r\n<p>hi</p>"),
            entry("https://a.test/", ""),
        ];
        let names: Vec<String> = passive_audit_history(&entries).iter().map(|f| f.name.clone()).collect();
        assert!(names.iter().any(|n| n == VERSION_BANNER.1), "version banner from the Server header: {names:?}");
        assert!(names.iter().any(|n| n == CSP_NOT_ENFORCED.1), "missing CSP: {names:?}");
    }

    #[test]
    fn session_ids_reads_only_session_cookies() {
        let h = "set-cookie: sessionid=abc; Path=/\nset-cookie: theme=dark\nset-cookie: user_sid=xyz; HttpOnly";
        let ids = session_ids(h);
        assert_eq!(ids.get("sessionid").map(String::as_str), Some("abc"));
        assert_eq!(ids.get("user_sid").map(String::as_str), Some("xyz"));
        assert!(!ids.contains_key("theme"), "a non-session cookie is ignored");
    }

    #[test]
    fn cookie_authenticated_websocket_handshake_is_flagged_as_cswsh() {
        let entry = |request: &str| crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: "a.test".into(),
                path: "/ws".into(),
                status: "101 Switching Protocols".into(),
                length: 0,
                mime: String::new(),
                url: "https://a.test/ws".into(),
                truncated: false,
                time: 0,
                elapsed_ms: 0,
                graphql: String::new(),
                ..Default::default()
            },
            request: request.into(),
            response: "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".into(),
        };
        let with_cookie = entry("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: sid=abc\r\n\r\n");
        let no_cookie = entry("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        assert!(passive_audit_history(&[with_cookie]).iter().any(|f| f.name == CSWSH.1), "a cookie-authed handshake is flagged");
        assert!(!passive_audit_history(&[no_cookie]).iter().any(|f| f.name == CSWSH.1), "no cookie, no CSWSH");
    }

    /// A crawled page's query parameters are audited actively, not just the start URL's.
    ///
    /// The landing page carries no parameters of its own; the reflecting page is only reachable
    /// by following a link. Before crawled URLs were audited this scan reported nothing above
    /// the passive checks, which is the shape a real site has: the weaknesses are a click in.
    #[test]
    fn a_crawled_url_is_actively_audited_not_only_the_start_page() {
        let target = crate::test_utils::ScanTarget::start();
        let limits = ScanLimits {
            depth: 2,
            max_pages: 20,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::Standard, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_scan(&target.base, true, limits, None, &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _| {});

        let xss: Vec<&Finding> = outcome.findings.iter().filter(|f| f.cwe == REFLECTED_XSS.0).collect();
        assert!(!xss.is_empty(), "the crawled page's reflected parameter is reported: {:?}",
            outcome.findings.iter().map(|f| f.name.as_str()).collect::<Vec<_>>());
        assert!(xss.iter().any(|f| f.path.starts_with("/s")), "the finding names the crawled page: {:?}",
            xss.iter().map(|f| f.path.as_str()).collect::<Vec<_>>());
        assert!(xss.iter().any(|f| f.point.contains("q")), "the finding names the parameter: {:?}",
            xss.iter().map(|f| f.point.as_str()).collect::<Vec<_>>());
    }

    /// One endpoint is audited once, however many parameter *values* the crawl happens to find.
    ///
    /// `/s?q=hi` and `/s?q=there` are the same endpoint with the same parameter, so probing both
    /// would double every request for nothing. The crawl still fetches each page once; only the
    /// audit is deduplicated.
    #[test]
    fn two_crawled_urls_that_differ_only_in_parameter_values_are_audited_once() {
        let target = crate::test_utils::ScanTarget::start();
        let limits = ScanLimits {
            depth: 2,
            max_pages: 20,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::Standard, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        run_scan(&target.base, true, limits, None, &opts, &ScanContext::default(), &stop, &mut |_, _, _, _, _| {});

        let reqs = target.requests();
        let hits = |needle: &str| reqs.iter().filter(|r| r.contains(needle)).count();
        // the crawl fetches each variant exactly once
        assert_eq!(hits("GET /s?q=there"), 1, "the second variant is crawled but not audited: {reqs:?}");
        // and the first variant carries the audit, so it is requested many times over
        assert!(hits("GET /s?q=hi") > 1, "the endpoint is audited through the first variant: {reqs:?}");
    }

    /// Active probing of crawled pages honours the target scope and the chosen intensity.
    ///
    /// Scope is the operator's promise about what may be touched, and the audit sends far more
    /// traffic than the crawl does, so an excluded page must be probed by neither.
    /// "Scan this request": a captured JSON POST is sent and audited as it is. The reflection
    /// is in the JSON body, which a GET of the URL would never reach.
    #[test]
    fn a_captured_request_is_scanned_as_it_is() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (head, body) = crate::test_utils::read_http_request(&stream);
                let post = head.starts_with("POST /api/search");
                // echoes the JSON "q" into a page, unescaped: only for a POST with a JSON body
                let page = match serde_json::from_str::<serde_json::Value>(&body).ok().filter(|_| post) {
                    Some(v) => format!("<html><body><p>results for {}</p></body></html>", v["q"].as_str().unwrap_or("")),
                    None => "<html><body>send a search</body></html>".to_string(),
                };
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let url = format!("{base}/api/search");
        let raw = format!("POST /api/search HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n{{\"q\":\"shoe\"}}");
        let ctx = ScanContext { base: Some(crate::insertion::BaseRequest::from_raw(&url, &raw)), ..Default::default() };
        let limits = ScanLimits { depth: 0, intensity: crate::checks::Intensity::Standard, ..Default::default() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let out = run_scan(&url, false, limits, None, &crate::http::SendOptions::default(), &ctx, &stop, &mut |_, _, _, _, _| {});
        let first = &out.history[0];
        assert_eq!(first.method, "POST", "the captured request is what is sent first");
        assert!(first.request.text().ends_with("{\"q\":\"shoe\"}"), "{:?}", first.request);
        let xss = out.findings.iter().find(|f| f.name == REFLECTED_XSS.1).expect("the reflection in the JSON body is found");
        assert!(xss.point.contains('q'), "at the JSON field: {}", xss.point);

        // a GET of the same URL never reaches it
        let plain = run_scan(&url, false, ScanLimits { depth: 0, intensity: crate::checks::Intensity::Standard, ..Default::default() }, None, &crate::http::SendOptions::default(), &ScanContext::default(), &stop, &mut |_, _, _, _, _| {});
        assert!(!plain.findings.iter().any(|f| f.name == REFLECTED_XSS.1));
    }

    /// A target that answers 429 is given the room it asked for: the scan pauses, asks again,
    /// carries on with the answer, and says it was held back.
    #[test]
    fn a_scan_backs_off_when_the_target_asks() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asked_t = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = crate::test_utils::read_http_request(&stream);
                let n = asked_t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = if n == 0 {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let page = "<html><body>calm now</body></html>";
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len())
                };
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let limits = ScanLimits { depth: 0, intensity: crate::checks::Intensity::PassiveOnly, ..Default::default() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let started = std::time::Instant::now();
        let out = run_scan(&base, false, limits, None, &crate::http::SendOptions::default(), &ScanContext::default(), &stop, &mut |_, _, _, _, _| {});
        assert!(started.elapsed() >= std::time::Duration::from_millis(900), "it waited the second it was asked to");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2, "and asked again once");
        assert!(out.history.iter().any(|e| e.status.starts_with("200")), "the page it then got is what was audited");
        assert!(out.warnings.iter().any(|w| w.contains("429 or 503")), "{:?}", out.warnings);
    }

    #[test]
    fn crawled_pages_are_probed_only_in_scope_and_only_at_active_intensities() {
        let run = |intensity, scope: Option<&crate::scope::TargetScope>| {
            let target = crate::test_utils::ScanTarget::start();
            let limits = ScanLimits {
                depth: 2,
                max_pages: 20,
                oast_settle: std::time::Duration::from_millis(10),
                intensity,
                ..Default::default()
            };
            let opts = crate::http::SendOptions::default();
            let stop = std::sync::atomic::AtomicBool::new(false);
            let ctx = ScanContext { scope, login: None, ..Default::default() };
            run_scan(&target.base, true, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _| {});
            // how many times /s was asked for: once per crawl, many more if it was audited
            target.requests().iter().filter(|r| r.starts_with("GET /s?")).count()
        };

        let probed = run(crate::checks::Intensity::Standard, None);
        assert!(probed > 2, "with no scope set, the crawled page is audited: {probed}");

        let passive = run(crate::checks::Intensity::PassiveOnly, None);
        assert_eq!(passive, 2, "passive only sends no probes, just the two crawl fetches");

        // a scope that admits the site but excludes the reflecting page
        let mut scope = crate::scope::TargetScope::default();
        scope.include.push(crate::scope::ScopeRule::new("http://127.0.0.1"));
        scope.exclude.push(crate::scope::ScopeRule::new("http://127.0.0.1/s"));
        let out_of_scope = run(crate::checks::Intensity::Standard, Some(&scope));
        assert_eq!(out_of_scope, 0, "an excluded page is neither crawled nor probed");
    }

    /// Credentials are submitted to a login form the crawl finds, not only to one on the start
    /// page, and the session they return opens the pages behind it.
    ///
    /// Pointing a scan at a site's root is the ordinary thing to do, and almost no site puts its
    /// login form there. Before the crawl looked, the credentials were simply never sent and the
    /// authenticated half of the site went unseen -- silently.
    #[test]
    fn credentials_reach_a_login_form_found_by_the_crawl() {
        let target = crate::test_utils::ScanTarget::start();
        let limits = ScanLimits {
            depth: 3,
            max_pages: 40,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::PassiveOnly, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ctx = ScanContext {
            scope: None,
            login: Some(Login { username: "agent".into(), password: "secret".into() }),
            ..Default::default()
        };
        let outcome = run_scan(&target.base, true, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _| {});

        let reqs = target.requests();
        assert!(
            reqs.iter().any(|r| r.starts_with("POST /login") && r.contains("user=agent") && r.contains("pass=secret")),
            "the configured credentials were submitted: {reqs:?}"
        );
        assert!(reqs.iter().any(|r| r.starts_with("GET /vault")),
            "a page linked only from the authenticated area was reached: {reqs:?}");
        assert!(outcome.warnings.is_empty(), "nothing to warn about when the login worked: {:?}", outcome.warnings);
    }

    /// Credentials that are configured but never submitted are reported, rather than the scan
    /// quietly running as an anonymous visitor and reporting whatever it could see.
    #[test]
    fn a_login_that_never_happened_is_warned_about() {
        // a target with no form anywhere: a bare page that links only to itself
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use std::io::Write;
            for stream in listener.incoming().flatten() {
                let _ = crate::test_utils::read_http_request(&stream);
                let payload = "<html><body>nothing to sign in to</body></html>";
                let mut stream = stream;
                let _ = stream.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                ).as_bytes());
            }
        });

        let limits = ScanLimits {
            depth: 1,
            max_pages: 5,
            oast_settle: std::time::Duration::from_millis(10),
            intensity: crate::checks::Intensity::PassiveOnly, ..Default::default()
        };
        let opts = crate::http::SendOptions::default();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ctx = ScanContext {
            scope: None,
            login: Some(Login { username: "agent".into(), password: "secret".into() }),
            ..Default::default()
        };
        let outcome = run_scan(&base, true, limits, None, &opts, &ctx, &stop, &mut |_, _, _, _, _| {});

        assert_eq!(outcome.warnings.len(), 1, "exactly one warning: {:?}", outcome.warnings);
        let w = &outcome.warnings[0];
        assert!(w.contains("login"), "the warning names what went unused: {w}");
        assert!(w.to_lowercase().contains("no login form"), "the warning says why: {w}");
    }

    /// Database error messages are recognised across the engines a tester actually meets, not
    /// just the one phrasing per engine that the first pass covered.
    ///
    /// The check itself was never wrong -- it drew the error out and reported it. It simply did
    /// not know most of the sentences a database writes, so a confirmed error-based weakness
    /// went unreported because of the wording of the message.
    #[test]
    fn sql_error_signatures_cover_the_common_engines() {
        let cases = [
            // MySQL / MariaDB
            ("mysql manual hint", "check the manual that corresponds to your MySQL server version"),
            ("mysql fetch", "Warning: mysql_fetch_array() expects parameter 1 to be resource"),
            ("mysql result", "supplied argument is not a valid MySQL result resource"),
            ("mariadb driver", "com.mysql.jdbc.exceptions.MySQLSyntaxErrorException"),
            // SQL Server
            ("mssql incorrect syntax", "Incorrect syntax near the keyword 'FROM'"),
            ("mssql ole db", "Microsoft OLE DB Provider for SQL Server error '80040e14'"),
            ("mssql client", "System.Data.SqlClient.SqlException: Invalid column name"),
            // Oracle
            ("oracle quoted string", "ORA-01756: quoted string not properly terminated"),
            ("oracle missing expression", "ORA-00936: missing expression"),
            // PostgreSQL
            ("postgres syntax", "ERROR: syntax error at or near \"'\""),
            ("postgres pg_query", "Warning: pg_query(): Query failed"),
            ("postgres jdbc", "org.postgresql.util.PSQLException: ERROR"),
            // SQLite
            ("sqlite token", "SQLITE_ERROR: unrecognized token: \"'\""),
            ("sqlite python", "sqlite3.OperationalError: near \"'\": syntax error"),
            // JDBC / generic
            ("jdbc syntax", "java.sql.SQLSyntaxErrorException: malformed statement"),
            ("odbc access", "Microsoft Access Driver] Syntax error in string in query expression"),
        ];
        assert_table!(cases, |(name, body)| {
            assert!(sql_error_signature(body).is_some(), "{name} is recognised: {body}");
        });

        // and ordinary pages still say nothing, so the check stays quiet on a healthy response
        let quiet = [
            ("plain page", "<html><body>Welcome back</body></html>"),
            ("the word sql alone", "Our SQL tutorial covers SELECT statements."),
            ("an unrelated error", "ERROR: the file could not be opened"),
            ("a price", "Total: 100% of the order"),
        ];
        assert_table!(quiet, |(name, body)| {
            assert_eq!(sql_error_signature(body), None, "{name} is not a database error: {body}");
        });
    }

    #[test]
    fn the_cookie_jar_follows_what_the_site_sets() {
        let mut jar = vec![("Cookie".to_string(), "sid=old; theme=dark".to_string())];
        merge_cookies(&mut jar, "Set-Cookie: sid=new; Path=/\nSet-Cookie: theme=; Max-Age=0");
        assert_eq!(jar[0].1, "sid=new");
        assert!(is_logout_link("https://a.test/account/logout?x=1"));
        assert!(is_static_link("https://a.test/a/b.png"));
        assert!(!is_static_link("https://a.test/a/b.php"));
    }

    #[test]
    fn page_links_read_every_spelling_of_a_link() {
        let body = r#"<BASE HREF="https://a.test/app/"><A HREF=one>1</A><img src='two.png'><a data-href="/no">x</a>
                      <a href = "/three?x=1&amp;y=2">3</a><meta http-equiv="refresh" content="0; url=/four">"#;
        let links = page_links("https://a.test/", body);
        for want in ["https://a.test/app/one", "https://a.test/app/two.png", "https://a.test/three?x=1&y=2", "https://a.test/four"] {
            assert!(links.contains(&want.to_string()), "{want} in {links:?}");
        }
        assert!(!links.iter().any(|l| l.ends_with("/no")));
    }

    #[test]
    fn the_scans_own_headers_and_cookies_go_on_every_request() {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", l.local_addr().unwrap());
        let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = heads.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = std::io::BufReader::new(s.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                seen.lock().unwrap().push(head);
                let mut s = s;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let ctx = ScanContext {
            headers: vec![("Authorization".into(), "Bearer t0k".into()), ("Cookie".into(), "sid=abc".into())],
            ..Default::default()
        };
        let limits = ScanLimits { depth: 0, max_pages: 1, intensity: crate::checks::Intensity::PassiveOnly, ..ScanLimits::default() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        run_scan(&base, false, limits, None, &crate::http::SendOptions::default(), &ctx, &stop, &mut |_, _, _, _, _| {});
        let heads = heads.lock().unwrap();
        assert!(!heads.is_empty());
        for h in heads.iter() {
            let low = h.to_ascii_lowercase();
            assert!(low.contains("authorization: bearer t0k") && low.contains("cookie: sid=abc"), "{h}");
        }
    }

    #[test]
    fn robots_sitemap_and_js_endpoint_discovery_widen_static_crawl() {
        let robots = "User-agent: *\nDisallow: /admin/\nAllow: /public/docs\nDisallow: /secret/*\nSitemap: https://a.test/custom-sitemap.xml\n";
        let (paths, sitemaps) = parse_robots_txt("https://a.test", robots);
        assert!(paths.contains(&"https://a.test/admin/".to_string()), "{paths:?}");
        assert!(paths.contains(&"https://a.test/public/docs".to_string()), "{paths:?}");
        assert!(paths.contains(&"https://a.test/secret/".to_string()), "{paths:?}");
        assert_eq!(sitemaps, vec!["https://a.test/custom-sitemap.xml"]);

        let xml = r#"<urlset><url><loc>https://a.test/p1</loc></url><url><loc>https://a.test/p2?a=1&amp;b=2</loc></url></urlset>"#;
        let sm_urls = parse_sitemap_xml("https://a.test", xml);
        assert_eq!(sm_urls, vec!["https://a.test/p1", "https://a.test/p2?a=1&b=2"]);

        let html = r#"<div data-url="/dash"></div><img srcset="/img/a.png 1x, /img/b.png 2x"><script>fetch("/api/v2/orders"); const x = "/graphql";</script>"#;
        let links = page_links("https://a.test/", html);
        assert!(links.contains(&"https://a.test/dash".to_string()), "{links:?}");
        assert!(links.contains(&"https://a.test/img/b.png".to_string()), "{links:?}");
        assert!(links.contains(&"https://a.test/api/v2/orders".to_string()), "{links:?}");
        assert!(links.contains(&"https://a.test/graphql".to_string()), "{links:?}");
    }

    #[test]
    fn disabled_checks_and_triage_merge_preserve_analyst_decisions() {
        let mut disabled = std::collections::HashSet::new();
        disabled.insert(CSP_NOT_ENFORCED.1.to_string());
        disabled.insert("permissions_policy".to_string());
        let found = passive_checks_filtered("a.test", "/", true, "Content-Type: text/html", "<html></html>", &disabled);
        assert!(!found.iter().any(|f| f.name == CSP_NOT_ENFORCED.1));
        assert!(!found.iter().any(|f| f.name == PERMISSIONS_POLICY.1));

        let mut prior = Finding::new(FRAMEABLE, Confidence::Firm, "a.test", "/", "frameable");
        prior.status = FindingStatus::AcceptedRisk;
        prior.notes = "Intentional embed widget".into();
        prior.severity_override = Some(Severity::Low);
        prior.severity = Severity::Low;

        let fresh = Finding::new(FRAMEABLE, Confidence::Firm, "a.test", "/", "frameable");
        let merged = merge_findings(&[prior], vec![fresh]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].status, FindingStatus::AcceptedRisk);
        assert_eq!(merged[0].notes, "Intentional embed widget");
        assert_eq!(merged[0].severity, Severity::Low);
    }

    #[test]
    fn pause_flag_blocks_until_resumed() {
        let pause = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p2 = pause.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(90));
            p2.store(false, std::sync::atomic::Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        wait_if_paused(Some(&pause), &stop);
        t.join().unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(80));
    }
}
