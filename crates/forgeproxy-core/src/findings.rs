//! Shared finding, severity, confidence, and CWE issue definitions.
//!
//! Every issue the scanner can report is classified by its CWE number
//! (<https://cwe.mitre.org>), the public weakness taxonomy most scanners and reports share.

/// How serious a finding is, from false positive up to critical.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Severity {
    FalsePositive,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Information",
            Severity::FalsePositive => "False positive",
        }
    }

    /// Parse a severity name strictly (`None` for unrecognized values).
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" | "information" => Some(Severity::Info),
            _ => None,
        }
    }

    /// A severity by the name a program writes in a findings document, however it is cased.
    /// Anything else is taken as informational rather than refused, so one unfamiliar word
    /// does not cost the whole finding.
    pub fn from_name(name: &str) -> Self {
        Self::parse(name).unwrap_or(Severity::Info)
    }

    /// Printable/report RGB tuple for each severity (matching `LIGHT_WORKSTATION` tokens).
    pub fn rgb(&self) -> (u8, u8, u8) {
        match self {
            Severity::Critical => (0x86, 0x19, 0x8F),
            Severity::High => (0xAE, 0x25, 0x31),
            Severity::Medium => (0x85, 0x5C, 0x00),
            Severity::Low => (0x2A, 0x60, 0x98),
            Severity::Info => (0x5A, 0x64, 0x72),
            Severity::FalsePositive => (0x62, 0x6D, 0x7C),
        }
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
pub const CSP_NOT_ENFORCED: IssueDef =
    (693, "Content security policy: not enforced", Severity::Info);
pub const CLEARTEXT_PASSWORD: IssueDef = (523, "Cleartext submission of password", Severity::High);
pub const INPUT_REFLECTED: IssueDef =
    (20, "Input returned in response (reflected)", Severity::Info);
pub const TLS_COOKIE_NO_SECURE: IssueDef =
    (614, "TLS cookie without secure flag set", Severity::Medium);
pub const COOKIE_NO_HTTPONLY: IssueDef = (1004, "Cookie without HttpOnly flag set", Severity::Low);
pub const PASSWORD_AUTOCOMPLETE: IssueDef = (
    522,
    "Password field with autocomplete enabled",
    Severity::Low,
);
pub const FRAMEABLE: IssueDef = (
    1021,
    "Frameable response (potential Clickjacking)",
    Severity::Info,
);
pub const DIRECTORY_LISTING: IssueDef = (548, "Directory listing", Severity::Info);
pub const EMAIL_DISCLOSED: IssueDef = (200, "Email addresses disclosed", Severity::Info);
pub const PRIVATE_IP_DISCLOSED: IssueDef = (497, "Private IP addresses disclosed", Severity::Info);
pub const CACHEABLE_HTTPS: IssueDef = (525, "Cacheable HTTPS response", Severity::Info);
pub const HSTS_NOT_ENFORCED: IssueDef =
    (319, "Strict transport security not enforced", Severity::Low);

// --- Passive header, cookie, disclosure and client-side checks (no extra traffic) ----------
pub const CONTENT_TYPE_OPTIONS: IssueDef = (
    16,
    "Content type is not pinned (sniffing allowed)",
    Severity::Info,
);
pub const CORS_PERMISSIVE: IssueDef = (
    942,
    "Cross-origin resource sharing: permissive policy",
    Severity::Medium,
);
pub const CORS_CREDENTIALED_ORIGIN: IssueDef = (
    346,
    "Cross-origin resource sharing: credentials shared with a named origin",
    Severity::Medium,
);
pub const REFERRER_POLICY: IssueDef = (200, "Referrer policy not set", Severity::Info);
pub const VERSION_BANNER: IssueDef = (200, "Software version disclosed", Severity::Info);
pub const MIXED_CONTENT: IssueDef = (311, "Mixed content on a secure page", Severity::Medium);
pub const MISSING_SRI: IssueDef = (353, "Subresource integrity not used", Severity::Low);
pub const UNTRUSTED_INCLUSION: IssueDef = (
    829,
    "Active content included from an external origin",
    Severity::Low,
);
pub const COOKIE_NO_SAMESITE: IssueDef = (1275, "Cookie without SameSite attribute", Severity::Low);
pub const TOKEN_IN_URL: IssueDef = (
    598,
    "Sensitive information in the URL query string",
    Severity::Medium,
);
pub const JWT_UNSIGNED: IssueDef = (347, "Unsigned web token issued", Severity::Medium);
pub const JWT_UNPROTECTED: IssueDef = (327, "Web token carries no signature", Severity::Low);
pub const SECRET_IN_RESPONSE: IssueDef =
    (798, "Credential exposed in a response", Severity::Medium);
pub const SOURCE_MAP_EXPOSED: IssueDef = (540, "Source map reference exposed", Severity::Info);
pub const STACK_TRACE: IssueDef = (209, "Error message reveals internal detail", Severity::Low);
pub const DOM_XSS_SINK: IssueDef = (
    79,
    "Client-side input may reach a dangerous sink (DOM XSS)",
    Severity::Low,
);
pub const POSTMESSAGE_NO_ORIGIN: IssueDef = (
    345,
    "Cross-document message handler without an origin check",
    Severity::Low,
);
pub const CSP_WEAK: IssueDef = (
    693,
    "Content security policy: weak directives",
    Severity::Low,
);
pub const PERMISSIONS_POLICY: IssueDef = (693, "Permissions-Policy header not set", Severity::Info);
pub const CROSS_ORIGIN_ISOLATION: IssueDef = (
    693,
    "Cross-origin isolation headers not set",
    Severity::Info,
);
pub const COOKIE_PREFIX_INVALID: IssueDef =
    (16, "Cookie prefix requirements not met", Severity::Low);
pub const COOKIE_BROAD_SCOPE: IssueDef = (16, "Cookie scoped to a broad domain", Severity::Low);
pub const OUTDATED_LIBRARY: IssueDef = (
    829,
    "Outdated client-side library detected",
    Severity::Medium,
);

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
pub const GRAPHQL_BATCHING: IssueDef =
    (400, "GraphQL query batching not limited", Severity::Medium);
pub const GRAPHQL_FIELD_SUGGESTIONS: IssueDef =
    (200, "GraphQL field suggestions enabled", Severity::Info);
pub const GRAPHQL_ALIAS_LIMIT: IssueDef = (
    400,
    "GraphQL alias or depth limit not enforced",
    Severity::Medium,
);
pub const GRAPHQL_CSRF: IssueDef = (
    352,
    "GraphQL accepts GET or form-encoded requests",
    Severity::Medium,
);
pub const JWT_SIG_NOT_VERIFIED: IssueDef = (
    347,
    "Web token signature not verified by endpoint",
    Severity::High,
);
pub const JWT_WEAK_SECRET: IssueDef = (
    347,
    "Web token verified with candidate HMAC key",
    Severity::High,
);
pub const CORS_ORIGIN_REFLECTED: IssueDef = (
    942,
    "Cross-origin resource sharing: arbitrary origin reflected",
    Severity::High,
);
pub const HTTP_VERB_TAMPERING: IssueDef = (
    16,
    "HTTP method override or unexpected verb accepted",
    Severity::Medium,
);
pub const TLS_LEGACY_PROTOCOL: IssueDef = (
    327,
    "Legacy TLS protocol version accepted",
    Severity::Medium,
);
pub const TLS_CERT_ISSUE: IssueDef = (319, "TLS certificate validation issue", Severity::Low);
// Time-based variants (Thorough intensity only): confirmed by a response delay the probe caused.
pub const TIMED_SQL_INJECTION: IssueDef = (89, "SQL injection (time-based)", Severity::High);
pub const TIMED_COMMAND_INJECTION: IssueDef =
    (78, "OS command injection (time-based)", Severity::High);

// --- Crawler-driven & session-driven checks (forms, login, upgraded connections, access control) ---
pub const CSRF_MISSING: IssueDef = (
    352,
    "Anti-CSRF token missing on a state-changing form",
    Severity::Medium,
);
pub const SESSION_NOT_ROTATED: IssueDef = (
    384,
    "Session identifier not rotated after login",
    Severity::Medium,
);
pub const CSWSH: IssueDef = (1385, "Cross-site WebSocket hijacking", Severity::Medium);
pub const BROKEN_ACCESS_CONTROL: IssueDef = (
    639,
    "Broken access control (horizontal/vertical authorization bypass)",
    Severity::High,
);
pub const MISSING_AUTHORIZATION: IssueDef = (
    862,
    "Missing authorization (endpoint accessible without credentials)",
    Severity::High,
);

/// Out-of-band findings confirmed by an Interactor relay callback.
pub const BLIND_SSRF: IssueDef = (
    918,
    "Out-of-band resource load (potential SSRF)",
    Severity::High,
);
pub const BLIND_XXE: IssueDef = (
    611,
    "XML external entity injection (out-of-band)",
    Severity::High,
);
pub const OOB_COMMAND_INJECTION: IssueDef =
    (78, "OS command injection (out-of-band)", Severity::High);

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
    if cwe == NO_CWE {
        "No CWE".into()
    } else {
        format!("CWE-{cwe}")
    }
}

/// Project files saved before 1.0.2 numbered issues with large type indexes rather than CWE
/// numbers.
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

    /// Parse an analyst triage status label, defaulting to `New` if unrecognized.
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "confirmed" => FindingStatus::Confirmed,
            "false positive" | "false_positive" | "falsepositive" => FindingStatus::FalsePositive,
            "accepted risk" | "accepted_risk" | "acceptedrisk" => FindingStatus::AcceptedRisk,
            "resolved" => FindingStatus::Resolved,
            _ => FindingStatus::New,
        }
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
    /// URL scheme (`"http"` or `"https"`) when known.
    #[serde(default)]
    pub scheme: String,
    pub host: String,
    /// HTTP method (`"GET"`, `"POST"`, etc.) when known.
    #[serde(default)]
    pub method: String,
    pub path: String,
    pub detail: String,
    /// What to do about it.
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub response: String,
    /// Which insertion point the finding was raised against, when an active check names one.
    #[serde(default)]
    pub point: String,
    /// The substituted test value kept so a reader can see what was sent.
    #[serde(default)]
    pub payload: String,
    /// Analyst triage status (`New`, `Confirmed`, `FalsePositive`, `AcceptedRisk`, `Resolved`).
    #[serde(default)]
    pub status: FindingStatus,
    /// Analyst notes attached to this finding.
    #[serde(default)]
    pub notes: String,
    /// Original severity before false-positive dismissal or manual severity override.
    #[serde(default)]
    pub original_severity: Option<Severity>,
    /// Optional manual severity override.
    #[serde(default)]
    pub severity_override: Option<Severity>,
    /// Byte offsets `(start, end)` highlighting the key signal inside `request`.
    #[serde(default)]
    pub req_highlights: Vec<(usize, usize)>,
    /// Byte offsets `(start, end)` highlighting the key signal inside `response`.
    #[serde(default)]
    pub resp_highlights: Vec<(usize, usize)>,
    /// Optional link to the recorded `.forge` history entry (`entries.id`) that produced this finding.
    #[serde(default)]
    pub entry_id: Option<usize>,
}

impl Default for Finding {
    fn default() -> Self {
        Finding {
            cwe: 0,
            name: String::new(),
            severity: Severity::Info,
            confidence: Confidence::Firm,
            scheme: String::new(),
            host: String::new(),
            method: String::new(),
            path: String::new(),
            detail: String::new(),
            remediation: String::new(),
            request: String::new(),
            response: String::new(),
            point: String::new(),
            payload: String::new(),
            status: FindingStatus::New,
            notes: String::new(),
            original_severity: None,
            severity_override: None,
            req_highlights: Vec::new(),
            resp_highlights: Vec::new(),
            entry_id: None,
        }
    }
}

/// Canonical finding identity used across deduplication, triage merging, and baseline diffing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FindingKey {
    pub cwe: u32,
    pub name: String,
    pub scheme: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub point: String,
}

impl FindingKey {
    /// Build a canonical [`FindingKey`] from raw finding metadata, normalizing host/scheme/method
    /// case, stripping query/fragment on endpoint issues, and collapsing path/method on host-level
    /// issues.
    pub fn from_parts(
        cwe: u32,
        name: &str,
        scheme: &str,
        host: &str,
        method: &str,
        path: &str,
        point: &str,
    ) -> Self {
        let name = name.trim().to_string();
        let scheme = scheme.trim().to_ascii_lowercase();
        let host = host.trim().to_ascii_lowercase();
        let host_wide = is_host_level_issue(cwe, &name);
        let method = if host_wide {
            String::new()
        } else {
            method.trim().to_ascii_uppercase()
        };
        let path = if host_wide {
            String::new()
        } else {
            path.trim().split(['?', '#']).next().unwrap_or("").to_string()
        };
        let point = point.trim().to_string();
        Self {
            cwe,
            name,
            scheme,
            host,
            method,
            path,
            point,
        }
    }

    /// Stable string fingerprint matching `FindingKey` equality.
    pub fn fingerprint(&self) -> String {
        format!(
            "cwe:{}|name:{}|scheme:{}|host:{}|method:{}|path:{}|point:{}",
            self.cwe, self.name, self.scheme, self.host, self.method, self.path, self.point
        )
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
            original_severity: Some(def.2),
            ..Default::default()
        }
    }

    /// Stable deduplication key across scans.
    pub fn dedup_key(&self) -> FindingKey {
        FindingKey::from_parts(
            self.cwe,
            &self.name,
            &self.scheme,
            &self.host,
            &self.method,
            &self.path,
            &self.point,
        )
    }

    /// True when this finding is marked as a false positive in either `severity` or `status`.
    pub fn is_false_positive(&self) -> bool {
        self.severity == Severity::FalsePositive || self.status == FindingStatus::FalsePositive
    }

    /// True when this finding describes a host-wide property rather than a single endpoint.
    pub fn is_host_level(&self) -> bool {
        is_host_level_issue(self.cwe, &self.name)
    }

    /// Original severity recorded for this finding, falling back to `typical_severity`.
    pub fn base_severity(&self) -> Severity {
        self.original_severity
            .filter(|&s| s != Severity::FalsePositive)
            .unwrap_or_else(|| crate::issue_defs::typical_severity(self.cwe, &self.name))
    }

    /// Effective severity restored when undoing false-positive dismissal.
    pub fn restored_severity(&self) -> Severity {
        self.severity_override
            .filter(|&s| s != Severity::FalsePositive)
            .unwrap_or_else(|| self.base_severity())
    }

    /// Toggle false-positive state while preserving `original_severity` for later restoration.
    pub fn set_false_positive(&mut self, fp: bool) {
        if fp {
            if self.original_severity.is_none()
                && self.severity != Severity::FalsePositive
                && self.severity_override.is_none()
            {
                self.original_severity = Some(self.severity);
            }
            self.severity = Severity::FalsePositive;
            self.status = FindingStatus::FalsePositive;
        } else {
            self.severity = self.restored_severity();
            if self.status == FindingStatus::FalsePositive {
                self.status = FindingStatus::New;
            }
        }
    }

    /// Update analyst triage `status`, synchronizing `severity` on transitions into or out of
    /// `FindingStatus::FalsePositive` while preserving `original_severity`.
    pub fn set_status(&mut self, status: FindingStatus) {
        if status == FindingStatus::FalsePositive {
            if self.original_severity.is_none()
                && self.severity != Severity::FalsePositive
                && self.severity_override.is_none()
            {
                self.original_severity = Some(self.severity);
            }
            self.status = status;
            self.severity = Severity::FalsePositive;
        } else {
            self.status = status;
            if self.severity == Severity::FalsePositive {
                self.severity = self.restored_severity();
            }
        }
    }

    /// Set or clear a manual severity override, preserving `original_severity` when cleared.
    pub fn set_severity_override(&mut self, ov: Option<Severity>) {
        if self.original_severity.is_none()
            && self.severity != Severity::FalsePositive
            && self.severity_override.is_none()
        {
            self.original_severity = Some(self.severity);
        }
        self.severity_override = ov;
        if !self.is_false_positive() {
            self.severity = ov.unwrap_or_else(|| self.base_severity());
        }
    }

    /// Populate `req_highlights` and `resp_highlights` from `payload` or notable response markers
    /// when not already populated by a check.
    pub fn populate_highlights(&mut self) {
        if self.req_highlights.is_empty() && !self.request.is_empty() {
            if !self.payload.is_empty() {
                if let Some(pos) = self.request.find(&self.payload) {
                    self.req_highlights.push((pos, pos + self.payload.len()));
                } else {
                    let enc = crate::codec::url_encode(&self.payload, false);
                    if let Some(pos) = self.request.find(&enc) {
                        self.req_highlights.push((pos, pos + enc.len()));
                    }
                }
            }
            if self.req_highlights.is_empty() {
                if let Some(pname) = self
                    .point
                    .strip_prefix("query parameter \"")
                    .and_then(|s| s.strip_suffix('"'))
                    .filter(|s| !s.is_empty())
                {
                    if let Some(span) = find_query_param_span(&self.request, pname) {
                        self.req_highlights.push(span);
                    }
                }
            }
        }
        if self.resp_highlights.is_empty() && !self.response.is_empty() {
            if !self.payload.is_empty() {
                if let Some(pos) = self.response.find(&self.payload) {
                    self.resp_highlights.push((pos, pos + self.payload.len()));
                }
            }
            let (hdr_end, body_start) = response_split_offsets(&self.response);
            if self.resp_highlights.is_empty() {
                if let Some(cname) = self
                    .point
                    .strip_prefix("cookie \"")
                    .and_then(|s| s.strip_suffix('"'))
                    .filter(|s| !s.is_empty())
                {
                    if let Some(span) = find_set_cookie_span(&self.response[..hdr_end], cname) {
                        self.resp_highlights.push(span);
                    } else if let Some(pos) = self.response.find(cname) {
                        self.resp_highlights.push((pos, pos + cname.len()));
                    }
                }
            }
            if self.resp_highlights.is_empty() {
                if let Some(fname) = self
                    .point
                    .strip_prefix("response field \"")
                    .and_then(|s| s.strip_suffix('"'))
                    .filter(|s| !s.is_empty())
                {
                    if let Some(span) = find_body_token_span(&self.response, body_start, fname) {
                        self.resp_highlights.push(span);
                    }
                }
            }
            if self.resp_highlights.is_empty() && self.point == "PEM private key" {
                let lower = self.response.to_ascii_lowercase();
                if lower.len() == self.response.len() {
                    if let Some(start) = lower.find("-----begin") {
                        if self.response.is_char_boundary(start) {
                            let end = self.response[start..]
                                .find(['\r', '\n'])
                                .map_or(self.response.len(), |i| start + i);
                            if start < end {
                                self.resp_highlights.push((start, end));
                            }
                        }
                    }
                }
            }
            if self.resp_highlights.is_empty() && self.point == "Content-Security-Policy" {
                if let Some(span) = find_header_line_span(&self.response[..hdr_end], "content-security-policy:") {
                    self.resp_highlights.push(span);
                }
            }
            if self.resp_highlights.is_empty() && self.cwe == STACK_TRACE.0 && self.name == STACK_TRACE.1 {
                if let Some(span) = find_stack_trace_span(&self.response, body_start) {
                    self.resp_highlights.push(span);
                }
            }
        }
    }
}

/// Merge new findings into an existing finding list across scans, deduplicating on `dedup_key`
/// while preserving any prior analyst triage (`status`, `notes`, `severity_override`, and
/// `FalsePositive` marking) from earlier scans.
pub fn merge_findings(existing: &[Finding], incoming: Vec<Finding>) -> Vec<Finding> {
    let prior: std::collections::HashMap<FindingKey, &Finding> =
        existing.iter().map(|f| (f.dedup_key(), f)).collect();
    let mut combined: Vec<Finding> = existing.to_vec();
    for mut f in incoming {
        f.populate_highlights();
        if f.original_severity.is_none() && f.severity != Severity::FalsePositive {
            f.original_severity = Some(f.severity);
        }
        if let Some(prev) = prior.get(&f.dedup_key()) {
            if f.original_severity.is_none() {
                f.original_severity = prev.original_severity.filter(|&s| s != Severity::FalsePositive);
            }
            f.status = prev.status;
            f.notes = prev.notes.clone();
            f.severity_override = prev.severity_override;
            if prev.is_false_positive() {
                f.severity = Severity::FalsePositive;
                f.status = FindingStatus::FalsePositive;
            } else if let Some(ov) = prev.severity_override {
                f.severity = ov;
            }
        }
        combined.push(f);
    }
    consolidate(combined)
}

/// Issues that describe how a host answers rather than one page.
const HOST_LEVEL: [IssueDef; 12] = [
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
    TLS_LEGACY_PROTOCOL,
    TLS_CERT_ISSUE,
];

/// True when `(cwe, name)` identifies a host-wide issue (security header, server banner, TLS).
pub fn is_host_level_issue(cwe: u32, name: &str) -> bool {
    let trimmed = name.trim();
    HOST_LEVEL.iter().any(|d| d.0 == cwe && d.1 == trimmed)
}

/// One issue per canonical [`FindingKey`], highest severity first; host-wide issues once per host.
pub fn consolidate(fs: Vec<Finding>) -> Vec<Finding> {
    let mut index: std::collections::HashMap<FindingKey, usize> =
        std::collections::HashMap::new();
    let mut counts: Vec<usize> = Vec::new();
    let mut out: Vec<Finding> = Vec::new();
    for mut f in fs {
        f.populate_highlights();
        let key = f.dedup_key();
        match index.get(&key) {
            Some(&i) => {
                counts[i] += 1;
                if f.confidence.rank() > out[i].confidence.rank() {
                    if f.entry_id.is_none() {
                        f.entry_id = out[i].entry_id;
                    }
                    if f.original_severity.is_none() {
                        f.original_severity = out[i].original_severity;
                    }
                    out[i] = f;
                } else if out[i].entry_id.is_none() && f.entry_id.is_some() {
                    out[i].entry_id = f.entry_id;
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
        if f.is_host_level() && n > 1 && !f.detail.contains(" more responses from this host") {
            f.detail.push_str(&format!(
                " Seen on {} more responses from this host (first at {}).",
                n - 1,
                f.path
            ));
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.severity));
    out
}

fn response_split_offsets(raw: &str) -> (usize, usize) {
    match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(a), Some(b)) if a <= b => (a, a + 4),
        (Some(_), Some(b)) => (b, b + 2),
        (Some(a), None) => (a, a + 4),
        (None, Some(b)) => (b, b + 2),
        (None, None) => (raw.len(), 0),
    }
}

fn find_query_param_span(request: &str, pname: &str) -> Option<(usize, usize)> {
    let line_end = request.find(['\r', '\n']).unwrap_or(request.len());
    let first_line = &request[..line_end];
    let q_idx = first_line.find('?')?;
    let q_start = q_idx + 1;
    let q_end = first_line[q_start..]
        .find(|c: char| c.is_ascii_whitespace() || c == '#')
        .map_or(line_end, |i| q_start + i);
    let mut cur = q_start;
    let mut ci_match: Option<(usize, usize)> = None;
    for seg in request[q_start..q_end].split('&') {
        let seg_start = cur;
        let seg_end = cur + seg.len();
        cur = seg_end + 1;
        if let Some((k, _)) = seg.split_once('=') {
            if k == pname {
                return Some((seg_start, seg_end));
            }
            if ci_match.is_none() && k.eq_ignore_ascii_case(pname) {
                ci_match = Some((seg_start, seg_end));
            }
        }
    }
    ci_match
}

fn find_set_cookie_span(headers: &str, cname: &str) -> Option<(usize, usize)> {
    let assign = format!("{cname}=");
    let mut off = 0usize;
    let mut fallback: Option<(usize, usize)> = None;
    for raw_line in headers.split('\n') {
        let line_len = raw_line.len();
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        if trimmed.get(..11).is_some_and(|p| p.eq_ignore_ascii_case("set-cookie:")) {
            if let Some(pos) = line.find(&assign) {
                return Some((off + pos, off + pos + cname.len()));
            }
            if fallback.is_none() {
                if let Some(pos) = line.find(cname) {
                    fallback = Some((off + pos, off + pos + cname.len()));
                }
            }
        }
        off += line_len + 1;
    }
    fallback
}

fn find_header_line_span(headers: &str, prefix_lower: &str) -> Option<(usize, usize)> {
    let mut off = 0usize;
    for raw_line in headers.split('\n') {
        let line_len = raw_line.len();
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        let lead = line.len() - trimmed.len();
        if trimmed.get(..prefix_lower.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix_lower)) {
            return Some((off + lead, off + line.len()));
        }
        off += line_len + 1;
    }
    None
}

fn find_body_token_span(response: &str, body_start: usize, token: &str) -> Option<(usize, usize)> {
    let body = response.get(body_start..)?;
    if let Some(pos) = body.find(token) {
        return Some((body_start + pos, body_start + pos + token.len()));
    }
    let lower = body.to_ascii_lowercase();
    let ltoken = token.to_ascii_lowercase();
    if lower.len() == body.len() {
        if let Some(pos) = lower.find(&ltoken) {
            if body.is_char_boundary(pos) && body.is_char_boundary(pos + token.len()) {
                return Some((body_start + pos, body_start + pos + token.len()));
            }
        }
    }
    None
}

fn find_stack_trace_span(response: &str, body_start: usize) -> Option<(usize, usize)> {
    const TRACE_SIGNATURES: &[&str] = &[
        "traceback (most recent call last)",
        "exception in thread \"",
        "stack trace:",
        "nullreferenceexception",
        "fatal error: uncaught",
        "unhandled exception at",
    ];
    let body = response.get(body_start..)?;
    let lower = body.to_ascii_lowercase();
    if lower.len() == body.len() {
        let mut earliest: Option<usize> = None;
        for sig in TRACE_SIGNATURES {
            if let Some(pos) = lower.find(sig) {
                if body.is_char_boundary(pos) {
                    earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
                }
            }
        }
        if let Some(pos) = earliest {
            let abs = body_start + pos;
            let line_start = response[..abs].rfind('\n').map_or(0, |i| i + 1);
            let line_end = response[abs..].find(['\r', '\n']).map_or(response.len(), |i| abs + i);
            let line = &response[line_start..line_end];
            let lead = line.len() - line.trim_start().len();
            let s = line_start + lead;
            let e = s + line[lead..].trim_end().len();
            if s < e {
                return Some((s, e));
            }
        }
    }
    if let Some(re) = crate::regex_cache::get(r"(?m)^\s+at [\w$.<>/]+ ?\(?[^\s()]*:\d+") {
        if let Some(m) = re.find(body) {
            let matched = m.as_str();
            let lead = matched.len() - matched.trim_start().len();
            let abs = body_start + m.start() + lead;
            let line_end = response[abs..].find(['\r', '\n']).map_or(response.len(), |i| abs + i);
            if abs < line_end {
                return Some((abs, line_end));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn populate_highlights_covers_passive_artifacts() {
        let mut token_f = Finding::new(TOKEN_IN_URL, Confidence::Firm, "a.test", "/cb?next=/home&access_token=tok123&v=1", "detail");
        token_f.point = "query parameter \"access_token\"".into();
        token_f.request = "GET /cb?next=/home&access_token=tok123&v=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".into();
        token_f.populate_highlights();
        assert_eq!(token_f.req_highlights.len(), 1);
        let (rs, re) = token_f.req_highlights[0];
        assert_eq!(&token_f.request[rs..re], "access_token=tok123");

        let mut cookie_f = Finding::new(COOKIE_NO_HTTPONLY, Confidence::Certain, "a.test", "/", "detail");
        cookie_f.point = "cookie \"sid\"".into();
        cookie_f.response = "HTTP/1.1 200 OK\r\nX-Sid-Note: sid\r\nSet-Cookie: sid=abc; Path=/\r\n\r\nok".into();
        cookie_f.populate_highlights();
        assert_eq!(cookie_f.resp_highlights.len(), 1);
        let (cs, ce) = cookie_f.resp_highlights[0];
        assert_eq!(&cookie_f.response[cs..ce], "sid");
        assert!(cookie_f.response[..cs].contains("Set-Cookie: "));

        let mut secret_f = Finding::new(SECRET_IN_RESPONSE, Confidence::Tentative, "a.test", "/cfg", "detail");
        secret_f.point = "response field \"api_key\"".into();
        secret_f.response = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"api_key\":\"sk7Qz9Lm2Xv4Rt8Wn3Pb6Yc1\"}".into();
        secret_f.populate_highlights();
        assert_eq!(secret_f.resp_highlights.len(), 1);
        let (ss, se) = secret_f.resp_highlights[0];
        assert_eq!(&secret_f.response[ss..se], "api_key");

        let mut pem_f = Finding::new(SECRET_IN_RESPONSE, Confidence::Firm, "a.test", "/key", "detail");
        pem_f.point = "PEM private key".into();
        pem_f.response = "HTTP/1.1 200 OK\n\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA".into();
        pem_f.populate_highlights();
        assert_eq!(pem_f.resp_highlights.len(), 1);
        let (ps, pe) = pem_f.resp_highlights[0];
        assert_eq!(&pem_f.response[ps..pe], "-----BEGIN RSA PRIVATE KEY-----");

        let mut trace_sig = Finding::new(STACK_TRACE, Confidence::Firm, "a.test", "/err", "detail");
        trace_sig.response = "HTTP/1.1 500 Internal Server Error\n\nTraceback (most recent call last):\n  File \"app.py\", line 1".into();
        trace_sig.populate_highlights();
        assert_eq!(trace_sig.resp_highlights.len(), 1);
        let (ts, te) = trace_sig.resp_highlights[0];
        assert_eq!(&trace_sig.response[ts..te], "Traceback (most recent call last):");

        let mut trace_frame = Finding::new(STACK_TRACE, Confidence::Firm, "a.test", "/err", "detail");
        trace_frame.response = "HTTP/1.1 500 Internal Server Error\n\nError: x\n    at render (app.js:10:5)\n".into();
        trace_frame.populate_highlights();
        assert_eq!(trace_frame.resp_highlights.len(), 1);
        let (fs, fe) = trace_frame.resp_highlights[0];
        assert_eq!(&trace_frame.response[fs..fe], "at render (app.js:10:5)");
    }

    #[test]
    fn severity_parse_from_name_and_ordering() {
        assert_eq!(Severity::parse("critical"), Some(Severity::Critical));
        assert_eq!(Severity::parse("  CRITICAL "), Some(Severity::Critical));
        assert_eq!(Severity::parse("high"), Some(Severity::High));
        assert_eq!(Severity::parse("medium"), Some(Severity::Medium));
        assert_eq!(Severity::parse("low"), Some(Severity::Low));
        assert_eq!(Severity::parse("info"), Some(Severity::Info));
        assert_eq!(Severity::parse("Information"), Some(Severity::Info));
        assert_eq!(Severity::parse("hihg"), None);
        assert_eq!(Severity::parse("false positive"), None);
        assert_eq!(Severity::parse(""), None);

        assert_eq!(Severity::from_name("critical"), Severity::Critical);
        assert_eq!(Severity::from_name("unknown"), Severity::Info);
        assert_eq!(Severity::Critical.label(), "Critical");
        assert_eq!(Severity::Critical.rgb(), (0x86, 0x19, 0x8F));
        assert!(
            Severity::FalsePositive < Severity::Info
                && Severity::Info < Severity::Low
                && Severity::Low < Severity::Medium
                && Severity::Medium < Severity::High
                && Severity::High < Severity::Critical
        );
    }

    #[test]
    fn canonical_dedup_key_and_consolidate_strip_query_and_handle_host_level_and_scheme_method() {
        let mut c1 = Finding::new(COOKIE_NO_HTTPONLY, Confidence::Firm, "Shop.Test", "/items?page=1", "c1");
        c1.scheme = "HTTPS".into();
        c1.method = "get".into();
        c1.point = "cookie \"sid\"".into();
        let mut c2 = Finding::new(COOKIE_NO_HTTPONLY, Confidence::Certain, "shop.test", "/items?page=2", "c2");
        c2.scheme = "https".into();
        c2.method = "GET".into();
        c2.point = "cookie \"sid\"".into();
        assert_eq!(c1.dedup_key(), c2.dedup_key());
        let consolidated = consolidate(vec![c1, c2]);
        assert_eq!(consolidated.len(), 1, "query variations with non-empty point must consolidate");
        assert_eq!(consolidated[0].confidence, Confidence::Certain);

        // Active param findings on different query strings also collapse
        let mut a1 = Finding::new(SQL_INJECTION, Confidence::Firm, "shop.test", "/search?q=1&page=1", "a1");
        a1.scheme = "https".into();
        a1.method = "GET".into();
        a1.point = "query parameter \"q\"".into();
        let mut a2 = a1.clone();
        a2.path = "/search?q=1&page=2".into();
        assert_eq!(consolidate(vec![a1, a2]).len(), 1);

        // Distinct scheme and distinct method remain distinct on endpoint findings
        let mut http_login = Finding::new(CLEARTEXT_PASSWORD, Confidence::Firm, "shop.test", "/login", "http");
        http_login.scheme = "http".into();
        http_login.method = "POST".into();
        let mut https_login = http_login.clone();
        https_login.scheme = "https".into();
        let mut get_login = http_login.clone();
        get_login.method = "GET".into();
        assert_ne!(http_login.dedup_key(), https_login.dedup_key());
        assert_ne!(http_login.dedup_key(), get_login.dedup_key());
        assert_eq!(consolidate(vec![http_login, https_login, get_login]).len(), 3);

        // HOST_LEVEL including TLS_LEGACY_PROTOCOL and TLS_CERT_ISSUE normalize path & method
        let mut tls1 = Finding::new(TLS_LEGACY_PROTOCOL, Confidence::Firm, "Shop.Test", "/a?x=1", "tls1");
        tls1.scheme = "https".into();
        tls1.method = "GET".into();
        let mut tls2 = Finding::new(TLS_LEGACY_PROTOCOL, Confidence::Certain, "shop.test", "/b?y=2", "tls2");
        tls2.scheme = "https".into();
        tls2.method = "POST".into();
        assert_eq!(tls1.dedup_key(), tls2.dedup_key());
        let tls_out = consolidate(vec![tls1, tls2]);
        assert_eq!(tls_out.len(), 1);
        assert!(tls_out[0].detail.contains("Seen on 1 more responses from this host"));

        let mut cert1 = Finding::new(TLS_CERT_ISSUE, Confidence::Firm, "shop.test", "/one", "c1");
        cert1.scheme = "https".into();
        let mut cert2 = Finding::new(TLS_CERT_ISSUE, Confidence::Firm, "shop.test", "/two", "c2");
        cert2.scheme = "https".into();
        assert_eq!(consolidate(vec![cert1, cert2]).len(), 1);
    }

    #[test]
    fn original_severity_preserved_across_fp_and_override_triage() {
        // Imported / Nuclei / Rhai finding with NO_CWE and High severity
        let mut f = Finding {
            cwe: NO_CWE,
            name: "CVE-2026-1234 Remote Code Execution".into(),
            severity: Severity::High,
            original_severity: Some(Severity::High),
            confidence: Confidence::Firm,
            scheme: "https".into(),
            host: "api.test".into(),
            method: "GET".into(),
            path: "/admin".into(),
            ..Default::default()
        };
        f.set_false_positive(true);
        assert_eq!(f.severity, Severity::FalsePositive);
        assert_eq!(f.status, FindingStatus::FalsePositive);
        assert_eq!(f.original_severity, Some(Severity::High));
        assert!(f.is_false_positive());

        f.set_false_positive(false);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.status, FindingStatus::New);

        // Status transition to/from FalsePositive
        f.set_status(FindingStatus::FalsePositive);
        assert_eq!(f.severity, Severity::FalsePositive);
        f.set_status(FindingStatus::Confirmed);
        assert_eq!(f.severity, Severity::High);

        // Severity override set and cleared back to Default
        f.set_severity_override(Some(Severity::Critical));
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.original_severity, Some(Severity::High));
        f.set_severity_override(None);
        assert_eq!(f.severity, Severity::High);

        // Legacy finding loaded without original_severity snapshots its current severity on first triage
        let mut legacy = Finding {
            cwe: NO_CWE,
            name: "Legacy Rhai High".into(),
            severity: Severity::High,
            original_severity: None,
            ..Default::default()
        };
        legacy.set_false_positive(true);
        assert_eq!(legacy.original_severity, Some(Severity::High));
        legacy.set_false_positive(false);
        assert_eq!(legacy.severity, Severity::High);
    }

    #[test]
    fn merge_findings_preserves_triage_across_confidence_upgrades_and_queries() {
        let mut existing = Finding::new(COOKIE_NO_HTTPONLY, Confidence::Firm, "shop.test", "/items?page=1", "old");
        existing.scheme = "https".into();
        existing.method = "GET".into();
        existing.point = "cookie \"sid\"".into();
        existing.notes = "Accepted for legacy subdomain".into();
        existing.set_false_positive(true);

        let mut incoming = Finding::new(COOKIE_NO_HTTPONLY, Confidence::Certain, "shop.test", "/items?page=99", "new");
        incoming.scheme = "https".into();
        incoming.method = "GET".into();
        incoming.point = "cookie \"sid\"".into();

        let merged = merge_findings(&[existing], vec![incoming]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].confidence, Confidence::Certain);
        assert_eq!(merged[0].status, FindingStatus::FalsePositive);
        assert_eq!(merged[0].severity, Severity::FalsePositive);
        assert_eq!(merged[0].original_severity, Some(Severity::Low));
        assert_eq!(merged[0].notes, "Accepted for legacy subdomain");
    }
}
