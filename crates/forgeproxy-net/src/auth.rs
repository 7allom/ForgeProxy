//! Per-host platform authentication (Basic, Bearer, Digest, NTLMv2) and client TLS
//! certificates (PEM chains and PKCS#8 / PKCS#1 / SEC1 private keys) for outgoing
//! connections made by the Proxy and the manual/automated tools.

use md5::Digest as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Authentication scheme applied to matching destination hosts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    #[default]
    Basic,
    Bearer,
    Digest,
    Ntlm,
    ApiKey,
}

impl AuthScheme {
    pub const ALL: [AuthScheme; 5] = [
        AuthScheme::Basic,
        AuthScheme::Bearer,
        AuthScheme::Digest,
        AuthScheme::Ntlm,
        AuthScheme::ApiKey,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AuthScheme::Basic => "Basic",
            AuthScheme::Bearer => "Bearer",
            AuthScheme::Digest => "Digest",
            AuthScheme::Ntlm => "NTLM",
            AuthScheme::ApiKey => "API Key",
        }
    }
}

/// Per-host HTTP authentication rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlatformAuthRule {
    pub enabled: bool,
    /// Destination host pattern: exact host, `*.domain`, or `*`.
    pub host: String,
    /// Optional path prefix scope (e.g. `/api/`). Empty matches all paths on the host.
    pub path_prefix: String,
    pub scheme: AuthScheme,
    pub username: String,
    pub password: String,
    /// Optional domain name for NTLM (`CORP`).
    pub domain: String,
    /// Optional workstation name for NTLM (defaults to `FORGEPROXY`).
    pub workstation: String,
    /// Token value for Bearer authentication (without the `"Bearer "` prefix) or API key value.
    pub token: String,
    /// Header name for [`AuthScheme::ApiKey`] (defaults to `X-API-Key`).
    pub header_name: String,
    /// When true, replace an existing matching header instead of preserving what the client sent.
    pub overwrite_existing: bool,
}

impl Default for PlatformAuthRule {
    fn default() -> Self {
        PlatformAuthRule {
            enabled: true,
            host: String::new(),
            path_prefix: String::new(),
            scheme: AuthScheme::Basic,
            username: String::new(),
            password: String::new(),
            domain: String::new(),
            workstation: String::new(),
            token: String::new(),
            header_name: "X-API-Key".into(),
            overwrite_existing: false,
        }
    }
}

/// Per-host client TLS certificate rule (mutual TLS).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientCertRule {
    pub enabled: bool,
    /// Destination host pattern: exact host, `*.domain`, or `*`.
    pub host: String,
    /// Path to a PEM certificate chain (may also include the private key).
    pub cert_path: String,
    /// Optional separate PEM private key path; when empty, read from `cert_path`.
    pub key_path: String,
}

impl Default for ClientCertRule {
    fn default() -> Self {
        ClientCertRule {
            enabled: true,
            host: String::new(),
            cert_path: String::new(),
            key_path: String::new(),
        }
    }
}

/// Match a destination hostname (optionally with `:port`, including bracketed IPv6 like
/// `[::1]:8443`) against an upstream rule pattern (`*`, `*:port`, `*.example.com`,
/// `*.example.com:port`, `.example.com`, or an exact hostname / IP literal with optional `:port`).
/// A pattern with an explicit `:port` matches only that host and port; a pattern without a port
/// matches any port on that host. Case-insensitive.
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    let (pat_host_raw, pat_port_str) = crate::http::split_host_port(&pat);
    let pat_port = match pat_port_str {
        Some(ps) => match ps.parse::<u16>() {
            Ok(p) => Some(p),
            Err(_) => return false,
        },
        None => None,
    };
    let (raw_host, host_port_str) = crate::http::split_host_port(host);
    if let Some(expected_port) = pat_port {
        let actual_port = host_port_str.and_then(|p| p.parse::<u16>().ok());
        if actual_port != Some(expected_port) {
            return false;
        }
    }
    let h = norm(raw_host);
    if h.is_empty() {
        return false;
    }
    if pat_host_raw == "*" {
        return true;
    }
    if let Some(domain) = pat_host_raw.strip_prefix("*.").or_else(|| pat_host_raw.strip_prefix('.')) {
        let domain = norm(domain);
        !domain.is_empty()
            && (h == domain || (h.len() > domain.len() + 1 && h.ends_with(&format!(".{domain}"))))
    } else {
        norm(pat_host_raw) == h
    }
}

/// Match a request path against an optional path prefix (empty matches all paths).
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pref = prefix.trim();
    if pref.is_empty() || pref == "/" {
        return true;
    }
    let normalized = if pref.starts_with('/') {
        std::borrow::Cow::Borrowed(pref)
    } else {
        std::borrow::Cow::Owned(format!("/{pref}"))
    };
    let clean = path.split(['?', '#']).next().unwrap_or(path);
    if normalized.ends_with('/') {
        clean.starts_with(normalized.as_ref())
    } else {
        clean == normalized.as_ref() || clean.starts_with(&format!("{normalized}/"))
    }
}

/// First enabled platform auth rule whose host pattern matches `host`.
pub fn matching_auth<'a>(rules: &'a [PlatformAuthRule], host: &str) -> Option<&'a PlatformAuthRule> {
    matching_auth_for(rules, host, "/")
}

/// First enabled platform auth rule whose host pattern and optional path prefix match.
pub fn matching_auth_for<'a>(rules: &'a [PlatformAuthRule], host: &str, path: &str) -> Option<&'a PlatformAuthRule> {
    rules
        .iter()
        .find(|r| r.enabled && host_matches_pattern(host, &r.host) && path_matches_prefix(path, &r.path_prefix))
}

/// First enabled client certificate rule whose host pattern matches `host`.
pub fn matching_cert<'a>(rules: &'a [ClientCertRule], host: &str) -> Option<&'a ClientCertRule> {
    rules
        .iter()
        .find(|r| r.enabled && !r.cert_path.trim().is_empty() && host_matches_pattern(host, &r.host))
}

/// Effective NTLM workstation name for a rule.
pub fn ntlm_workstation(rule: &PlatformAuthRule) -> &str {
    let w = rule.workstation.trim();
    if w.is_empty() { "FORGEPROXY" } else { w }
}

/// Effective API key header name for a rule.
pub fn api_key_header_name(rule: &PlatformAuthRule) -> &str {
    let h = rule.header_name.trim();
    if h.is_empty() || h.contains(['\r', '\n', ':']) { "X-API-Key" } else { h }
}

/// Return a short validation warning if an enabled rule is missing required fields.
pub fn validate_platform_auth(rule: &PlatformAuthRule) -> Option<&'static str> {
    if rule.host.trim().is_empty() {
        return Some("Destination host is empty (use a hostname, *.domain, or *).");
    }
    match rule.scheme {
        AuthScheme::Basic | AuthScheme::Digest | AuthScheme::Ntlm => {
            if rule.username.is_empty() && rule.password.is_empty() {
                return Some("Username and password are both empty.");
            }
        }
        AuthScheme::Bearer => {
            if rule.token.trim().is_empty() {
                return Some("Bearer token is empty.");
            }
        }
        AuthScheme::ApiKey => {
            if rule.token.trim().is_empty() {
                return Some("API key value is empty.");
            }
        }
    }
    None
}

fn has_header_ctrl(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Preemptive `(header_name, header_value)` pair for schemes that need no server challenge
/// (Basic, Bearer, and ApiKey). Returns `None` for Digest and NTLM, which answer `401` challenges.
pub fn preemptive_header_entry(rule: &PlatformAuthRule) -> Option<(String, String)> {
    match rule.scheme {
        AuthScheme::Basic => {
            if rule.username.is_empty() && rule.password.is_empty() {
                return None;
            }
            let creds = format!("{}:{}", rule.username, rule.password);
            Some((
                "Authorization".to_string(),
                format!("Basic {}", crate::codec::base64_encode(creds.as_bytes(), false, true)),
            ))
        }
        AuthScheme::Bearer => {
            let tok = rule.token.trim();
            if tok.is_empty() || has_header_ctrl(tok) {
                return None;
            }
            let bare = tok.strip_prefix("Bearer ").or_else(|| tok.strip_prefix("bearer ")).unwrap_or(tok);
            Some(("Authorization".to_string(), format!("Bearer {bare}")))
        }
        AuthScheme::ApiKey => {
            let tok = rule.token.trim();
            if tok.is_empty() || has_header_ctrl(tok) {
                return None;
            }
            Some((api_key_header_name(rule).to_string(), tok.to_string()))
        }
        AuthScheme::Digest | AuthScheme::Ntlm => None,
    }
}

/// Preemptive `Authorization` header value for Basic/Bearer schemes.
pub fn preemptive_header(rule: &PlatformAuthRule) -> Option<String> {
    match rule.scheme {
        AuthScheme::Basic | AuthScheme::Bearer => preemptive_header_entry(rule).map(|(_, v)| v),
        AuthScheme::ApiKey | AuthScheme::Digest | AuthScheme::Ntlm => None,
    }
}

/// Whether a `WWW-Authenticate: Digest ...` challenge indicates `stale=true`.
pub fn digest_is_stale(www_authenticate: &str) -> bool {
    parse_digest_params(www_authenticate)
        .and_then(|p| p.get("stale").cloned())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

// ---- HTTP Digest authentication (RFC 2617 / RFC 7616) ------------------------------------

/// Parse `key="value"` and `key=token` parameters from a `WWW-Authenticate: Digest ...` challenge.
fn parse_digest_params(challenge: &str) -> Option<HashMap<String, String>> {
    let trimmed = challenge.trim();
    let lower = trimmed.to_ascii_lowercase();
    let idx = lower.find("digest ")?;
    let mut rest = &trimmed[idx + "digest ".len()..];
    let mut map = HashMap::new();
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq].trim().to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let val = if let Some(after) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = after.char_indices();
            let mut consumed = after.len();
            while let Some((i, ch)) = chars.next() {
                if ch == '\\' {
                    if let Some((_, next)) = chars.next() {
                        out.push(next);
                    }
                } else if ch == '"' {
                    consumed = i + 1;
                    break;
                } else {
                    out.push(ch);
                }
            }
            rest = &after[consumed..];
            out
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            let v = rest[..end].trim().to_string();
            rest = &rest[end..];
            v
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    (!map.is_empty()).then_some(map)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn digest_hash(algo: &str, data: &str) -> Option<String> {
    match algo {
        "md5" | "md5-sess" => Some(hex_lower(&md5::Md5::digest(data.as_bytes()))),
        "sha-256" | "sha-256-sess" => Some(hex_lower(&sha2::Sha256::digest(data.as_bytes()))),
        _ => None,
    }
}

/// Build an `Authorization: Digest ...` header value answering a `WWW-Authenticate` header.
/// Supports MD5, MD5-sess, SHA-256, SHA-256-sess, `qop="auth"`, and legacy RFC 2069 (no qop).
pub fn digest_authorization(
    www_authenticate: &str,
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    cnonce: &str,
    nc: u32,
) -> Option<String> {
    let params = parse_digest_params(www_authenticate)?;
    let realm = params.get("realm")?;
    let nonce = params.get("nonce")?;
    let raw_algo = params.get("algorithm").map(|s| s.as_str()).unwrap_or("MD5");
    let algo = raw_algo.to_ascii_lowercase();
    let mut ha1 = digest_hash(&algo, &format!("{username}:{realm}:{password}"))?;
    if algo.ends_with("-sess") {
        ha1 = digest_hash(&algo, &format!("{ha1}:{nonce}:{cnonce}"))?;
    }
    let ha2 = digest_hash(&algo, &format!("{method}:{uri}"))?;

    let use_auth_qop = params
        .get("qop")
        .is_some_and(|q| q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")));
    let nc_hex = format!("{nc:08x}");
    let response = if use_auth_qop {
        digest_hash(&algo, &format!("{ha1}:{nonce}:{nc_hex}:{cnonce}:auth:{ha2}"))?
    } else {
        digest_hash(&algo, &format!("{ha1}:{nonce}:{ha2}"))?
    };

    let quote = |s: &str| {
        s.replace(['\r', '\n', '\0'], "")
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    let mut out = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={}, response=\"{}\"",
        quote(username),
        quote(realm),
        quote(nonce),
        quote(uri),
        raw_algo,
        response
    );
    if use_auth_qop {
        out.push_str(&format!(", qop=auth, nc={nc_hex}, cnonce=\"{}\"", quote(cnonce)));
    }
    if let Some(opaque) = params.get("opaque") {
        out.push_str(&format!(", opaque=\"{}\"", quote(opaque)));
    }
    Some(out)
}

/// Generate a fresh random 16-hex-char client nonce for Digest authentication.
pub fn random_cnonce() -> String {
    use rand::Rng as _;
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    hex_lower(&bytes)
}

// ---- NTLMv2 authentication ([MS-NLMP]) ---------------------------------------------------

/// Pure-Rust MD4 (RFC 1320), used strictly for the NT hash `MD4(UTF-16LE(password))`.
fn md4(input: &[u8]) -> [u8; 16] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) = (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            x[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        // Round 1
        let f = |x: u32, y: u32, z: u32| (x & y) | ((!x) & z);
        for &(k, s) in &[
            (0, 3), (1, 7), (2, 11), (3, 19), (4, 3), (5, 7), (6, 11), (7, 19),
            (8, 3), (9, 7), (10, 11), (11, 19), (12, 3), (13, 7), (14, 11), (15, 19),
        ] {
            let t = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]).rotate_left(s);
            a = d; d = c; c = b; b = t;
        }
        // Round 2
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        for &(k, s) in &[
            (0, 3), (4, 5), (8, 9), (12, 13), (1, 3), (5, 5), (9, 9), (13, 13),
            (2, 3), (6, 5), (10, 9), (14, 13), (3, 3), (7, 5), (11, 9), (15, 13),
        ] {
            let t = a.wrapping_add(g(b, c, d)).wrapping_add(x[k]).wrapping_add(0x5a827999).rotate_left(s);
            a = d; d = c; c = b; b = t;
        }
        // Round 3
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        for &(k, s) in &[
            (0, 3), (8, 9), (4, 11), (12, 15), (2, 3), (10, 9), (6, 11), (14, 15),
            (1, 3), (9, 9), (5, 11), (13, 15), (3, 3), (11, 9), (7, 11), (15, 15),
        ] {
            let t = a.wrapping_add(h(b, c, d)).wrapping_add(x[k]).wrapping_add(0x6ed9eba1).rotate_left(s);
            a = d; d = c; c = b; b = t;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = md5::Md5::digest(key);
        k[..16].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = md5::Md5::new();
    inner.update(ipad);
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = md5::Md5::new();
    outer.update(opad);
    outer.update(ih);
    let mut out = [0u8; 16];
    out.copy_from_slice(&outer.finalize());
    out
}

fn utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Build an NTLM Type 1 (NEGOTIATE) `Authorization` header value (`NTLM <base64>`).
pub fn ntlm_type1() -> String {
    // NTLMSSP_NEGOTIATE_UNICODE | REQUEST_TARGET | NTLM | EXTENDED_SESSIONSECURITY | ALWAYS_SIGN
    const FLAGS: u32 = 0x0000_0001 | 0x0000_0004 | 0x0000_0200 | 0x0008_0000 | 0x0000_8000;
    let mut msg = Vec::with_capacity(32);
    msg.extend_from_slice(b"NTLMSSP\0");
    msg.extend_from_slice(&1u32.to_le_bytes());
    msg.extend_from_slice(&FLAGS.to_le_bytes());
    msg.extend_from_slice(&[0u8; 16]); // empty domain & workstation fields
    format!("NTLM {}", crate::codec::base64_encode(&msg, false, true))
}

/// Build an NTLMv2 Type 3 (AUTHENTICATE) `Authorization` header value answering a
/// `WWW-Authenticate: NTLM <base64(Type2)>` challenge.
pub fn ntlm_type3(
    www_authenticate: &str,
    username: &str,
    password: &str,
    domain: &str,
    workstation: &str,
    client_challenge: [u8; 8],
    timestamp_100ns: u64,
) -> Option<String> {
    let token = www_authenticate
        .trim()
        .strip_prefix("NTLM ")
        .or_else(|| www_authenticate.trim().strip_prefix("ntlm "))?
        .split([',', ' '])
        .next()?
        .trim();
    let type2 = crate::codec::base64_decode(token);
    if type2.len() < 32 || &type2[0..8] != b"NTLMSSP\0" {
        return None;
    }
    let msg_type = u32::from_le_bytes([type2[8], type2[9], type2[10], type2[11]]);
    if msg_type != 2 {
        return None;
    }
    let server_challenge = &type2[24..32];
    // Extract TargetInfo AV_PAIRS if present (Type 2 len >= 48)
    let target_info: &[u8] = if type2.len() >= 48 {
        let ti_len = u16::from_le_bytes([type2[40], type2[41]]) as usize;
        let ti_off = u32::from_le_bytes([type2[44], type2[45], type2[46], type2[47]]) as usize;
        if ti_off + ti_len <= type2.len() { &type2[ti_off..ti_off + ti_len] } else { &[] }
    } else {
        &[]
    };

    // NTLMv2 hash = HMAC-MD5(MD4(UTF16LE(password)), UTF16LE(UPPER(user) + domain))
    let nt_hash = md4(&utf16le(password));
    let identity = format!("{}{}", username.to_uppercase(), domain);
    let ntlmv2_hash = hmac_md5(&nt_hash, &utf16le(&identity));

    // NTLMv2 client blob ([MS-NLMP] §2.2.2.7)
    let mut blob = Vec::with_capacity(28 + target_info.len() + 4);
    blob.extend_from_slice(&[1, 1, 0, 0]); // RespType=1, HiRespType=1, Reserved1=0
    blob.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
    blob.extend_from_slice(&timestamp_100ns.to_le_bytes());
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&0u32.to_le_bytes()); // Reserved3
    blob.extend_from_slice(target_info);
    blob.extend_from_slice(&0u32.to_le_bytes()); // MsvAvEOL padding

    let mut nt_input = Vec::with_capacity(8 + blob.len());
    nt_input.extend_from_slice(server_challenge);
    nt_input.extend_from_slice(&blob);
    let nt_proof = hmac_md5(&ntlmv2_hash, &nt_input);
    let mut nt_resp = Vec::with_capacity(16 + blob.len());
    nt_resp.extend_from_slice(&nt_proof);
    nt_resp.extend_from_slice(&blob);

    // LMv2 response = HMAC-MD5(ntlmv2_hash, server_challenge || client_challenge) || client_challenge
    let mut lm_input = [0u8; 16];
    lm_input[..8].copy_from_slice(server_challenge);
    lm_input[8..16].copy_from_slice(&client_challenge);
    let lm_proof = hmac_md5(&ntlmv2_hash, &lm_input);
    let mut lm_resp = Vec::with_capacity(24);
    lm_resp.extend_from_slice(&lm_proof);
    lm_resp.extend_from_slice(&client_challenge);

    let dom_u16 = utf16le(domain);
    let user_u16 = utf16le(username);
    let ws_u16 = utf16le(workstation);

    const HEADER_LEN: usize = 64;
    let dom_off = HEADER_LEN;
    let user_off = dom_off + dom_u16.len();
    let ws_off = user_off + user_u16.len();
    let lm_off = ws_off + ws_u16.len();
    let nt_off = lm_off + lm_resp.len();
    let sess_off = nt_off + nt_resp.len();

    let push_secbuf = |buf: &mut Vec<u8>, len: usize, off: usize| {
        buf.extend_from_slice(&(len as u16).to_le_bytes());
        buf.extend_from_slice(&(len as u16).to_le_bytes());
        buf.extend_from_slice(&(off as u32).to_le_bytes());
    };

    const FLAGS: u32 = 0x0000_0001 | 0x0000_0200 | 0x0008_0000 | 0x0000_8000;
    let mut out = Vec::with_capacity(sess_off);
    out.extend_from_slice(b"NTLMSSP\0");
    out.extend_from_slice(&3u32.to_le_bytes());
    push_secbuf(&mut out, lm_resp.len(), lm_off);
    push_secbuf(&mut out, nt_resp.len(), nt_off);
    push_secbuf(&mut out, dom_u16.len(), dom_off);
    push_secbuf(&mut out, user_u16.len(), user_off);
    push_secbuf(&mut out, ws_u16.len(), ws_off);
    push_secbuf(&mut out, 0, sess_off);
    out.extend_from_slice(&FLAGS.to_le_bytes());
    debug_assert_eq!(out.len(), HEADER_LEN);
    out.extend_from_slice(&dom_u16);
    out.extend_from_slice(&user_u16);
    out.extend_from_slice(&ws_u16);
    out.extend_from_slice(&lm_resp);
    out.extend_from_slice(&nt_resp);
    Some(format!("NTLM {}", crate::codec::base64_encode(&out, false, true)))
}

/// Current Windows FILETIME (100-nanosecond ticks since 1601-01-01) and random 8-byte client challenge.
pub fn ntlm_now() -> ([u8; 8], u64) {
    use rand::Rng as _;
    let mut cc = [0u8; 8];
    rand::rng().fill_bytes(&mut cc);
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let filetime = (unix_secs + 11_644_473_600).saturating_mul(10_000_000);
    (cc, filetime)
}

// ---- PEM client certificate & key loading ------------------------------------------------

fn extract_pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(s) = rest.find(&begin) {
        let after = &rest[s + begin.len()..];
        let Some(e) = after.find(&end) else { break };
        let body: String = after[..e].chars().filter(|c| !c.is_whitespace()).collect();
        let der = crate::codec::base64_decode(&body);
        if !der.is_empty() {
            out.push(der);
        }
        rest = &after[e + end.len()..];
    }
    out
}

/// Parse one or more `-----BEGIN CERTIFICATE-----` PEM blocks into DER certificates.
pub fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let blocks = extract_pem_blocks(pem, "CERTIFICATE");
    if blocks.is_empty() {
        return Err("No PEM CERTIFICATE block found".into());
    }
    Ok(blocks.into_iter().map(CertificateDer::from).collect())
}

/// Parse a PEM private key (PKCS#8 `PRIVATE KEY`, PKCS#1 `RSA PRIVATE KEY`, or SEC1 `EC PRIVATE KEY`).
pub fn parse_pem_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    if let Some(der) = extract_pem_blocks(pem, "PRIVATE KEY").into_iter().next() {
        return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
    }
    if let Some(der) = extract_pem_blocks(pem, "RSA PRIVATE KEY").into_iter().next() {
        return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
    }
    if let Some(der) = extract_pem_blocks(pem, "EC PRIVATE KEY").into_iter().next() {
        return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
    }
    if pem.contains("ENCRYPTED PRIVATE KEY") {
        return Err("Encrypted PEM private keys are not supported; decrypt the key file first".into());
    }
    Err("No PEM private key block (PRIVATE KEY / RSA PRIVATE KEY / EC PRIVATE KEY) found".into())
}

/// Load a client certificate chain and private key from a [`ClientCertRule`].
pub fn load_client_cert(rule: &ClientCertRule) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cert_p = Path::new(rule.cert_path.trim());
    let cert_pem = std::fs::read_to_string(cert_p)
        .map_err(|e| format!("Could not read client certificate {}: {e}", cert_p.display()))?;
    let certs = parse_pem_certs(&cert_pem)?;
    let key_pem = if rule.key_path.trim().is_empty() {
        cert_pem
    } else {
        let key_p = Path::new(rule.key_path.trim());
        std::fs::read_to_string(key_p)
            .map_err(|e| format!("Could not read client private key {}: {e}", key_p.display()))?
    };
    let key = parse_pem_private_key(&key_pem)?;
    Ok((certs, key))
}

/// Validate a [`ClientCertRule`] and return a human-readable summary for the Settings UI.
pub fn validate_client_cert(rule: &ClientCertRule) -> Result<String, String> {
    let (certs, key) = load_client_cert(rule)?;
    // Verify rustls accepts the cert/key pair (catches mismatched key vs. cert immediately).
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let _ = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(certs.clone(), key)
        .map_err(|e| format!("Certificate/key mismatch or invalid key: {e}"))?;
    Ok(format!("Valid ({} cert{})", certs.len(), if certs.len() == 1 { "" } else { "s" }))
}

/// Insert or replace a header in a raw CRLF wire HTTP request (`wire`).
/// If `only_if_absent` is true and the request already carries `name`, returns `None`.
pub fn set_wire_header(wire: &[u8], name: &str, value: &str, only_if_absent: bool) -> Option<Vec<u8>> {
    if name.trim().is_empty() || name.contains(':') || has_header_ctrl(name) || has_header_ctrl(value) {
        return None;
    }
    let split = wire.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&wire[..split]).ok()?;
    let body = &wire[split + 4..];
    let lines: Vec<String> = head.split("\r\n").map(String::from).collect();
    let has = lines
        .iter()
        .skip(1)
        .any(|l| l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name)));
    if has && only_if_absent {
        return None;
    }
    let first = lines.first()?.clone();
    let mut kept: Vec<String> = vec![first];
    for l in lines.into_iter().skip(1) {
        if !l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name)) {
            kept.push(l);
        }
    }
    kept.push(format!("{name}: {value}"));
    let mut out = kept.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1320_md4_test_vectors() {
        assert_eq!(hex_lower(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex_lower(&md4(b"a")), "bde52cb31de33e46245e05fbdbd6fb24");
        assert_eq!(hex_lower(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex_lower(&md4(b"message digest")), "d9130a8164549fe818874806e1c7014b");
    }

    #[test]
    fn rfc2617_and_rfc7616_digest_vectors() {
        // RFC 2617 §3.5 official example
        let challenge = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let hdr = digest_authorization(challenge, "GET", "/dir/index.html", "Mufasa", "Circle Of Life", "0a4f113b", 1).unwrap();
        assert!(hdr.contains(r#"response="6629fae49393a05397450978507c4ef1""#), "{hdr}");
        assert!(hdr.contains(r#"opaque="5ccc069c403ebaf9f0171e9517f40e41""#), "{hdr}");
        assert!(hdr.contains("nc=00000001"), "{hdr}");

        // RFC 7616 SHA-256 Digest
        let sha_ch = r#"Digest realm="api@example.org", qop="auth", algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v""#;
        let sha_hdr = digest_authorization(sha_ch, "GET", "/doe.json", "Mufasa", "Circle of Life", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", 1).unwrap();
        assert!(sha_hdr.contains("algorithm=SHA-256"), "{sha_hdr}");
        assert!(sha_hdr.contains("response=\""), "{sha_hdr}");
    }

    #[test]
    fn ntlm_type1_and_type3_round_trip() {
        let t1 = ntlm_type1();
        assert!(t1.starts_with("NTLM "));
        let raw1 = crate::codec::base64_decode(t1.strip_prefix("NTLM ").unwrap());
        assert_eq!(&raw1[0..8], b"NTLMSSP\0");
        assert_eq!(u32::from_le_bytes([raw1[8], raw1[9], raw1[10], raw1[11]]), 1);

        // Minimal synthetic Type 2 challenge with server challenge [0x01..=0x08]
        let mut type2 = vec![0u8; 48];
        type2[0..8].copy_from_slice(b"NTLMSSP\0");
        type2[8..12].copy_from_slice(&2u32.to_le_bytes());
        type2[24..32].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let ch_hdr = format!("NTLM {}", crate::codec::base64_encode(&type2, false, true));
        let t3 = ntlm_type3(&ch_hdr, "alice", "Password1!", "CORP", "WORKSTATION", [9; 8], 133_000_000_000_000_000).unwrap();
        assert!(t3.starts_with("NTLM "));
        let raw3 = crate::codec::base64_decode(t3.strip_prefix("NTLM ").unwrap());
        assert_eq!(&raw3[0..8], b"NTLMSSP\0");
        assert_eq!(u32::from_le_bytes([raw3[8], raw3[9], raw3[10], raw3[11]]), 3);
        // NT response length is 16 (NTProofStr) + 32 (blob header + EOL) = 48
        let nt_len = u16::from_le_bytes([raw3[20], raw3[21]]);
        assert_eq!(nt_len, 48);
    }

    #[test]
    fn pem_client_cert_and_key_validate_and_load() {
        let ca = crate::ca::CertificateAuthority::generate().unwrap();
        let dir = std::env::temp_dir().join(format!("forgeproxy-mtls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let combined = dir.join("client.pem");
        std::fs::write(&combined, format!("{}\n{}", ca.ca_cert_pem, ca.ca_key_pem)).unwrap();
        let rule = ClientCertRule {
            enabled: true,
            host: "mtls.internal".into(),
            cert_path: combined.to_string_lossy().into_owned(),
            key_path: String::new(),
        };
        let summary = validate_client_cert(&rule).unwrap();
        assert_eq!(summary, "Valid (1 cert)");
        let (certs, _key) = load_client_cert(&rule).unwrap();
        assert_eq!(certs.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preemptive_basic_and_bearer_headers() {
        let basic = PlatformAuthRule {
            host: "*.internal".into(),
            scheme: AuthScheme::Basic,
            username: "admin".into(),
            password: "secret".into(),
            ..Default::default()
        };
        assert_eq!(preemptive_header(&basic).as_deref(), Some("Basic YWRtaW46c2VjcmV0"));
        let bearer = PlatformAuthRule {
            host: "api.test".into(),
            scheme: AuthScheme::Bearer,
            token: "tok123".into(),
            ..Default::default()
        };
        assert_eq!(preemptive_header(&bearer).as_deref(), Some("Bearer tok123"));
        let digest = PlatformAuthRule { scheme: AuthScheme::Digest, ..Default::default() };
        assert_eq!(preemptive_header(&digest), None);
    }

    #[test]
    fn api_key_path_prefix_stale_and_validation() {
        let api = PlatformAuthRule {
            host: "api.test".into(),
            path_prefix: "/v1".into(),
            scheme: AuthScheme::ApiKey,
            header_name: "X-Custom-Key".into(),
            token: "k123".into(),
            ..Default::default()
        };
        assert_eq!(
            preemptive_header_entry(&api),
            Some(("X-Custom-Key".into(), "k123".into()))
        );
        assert!(matching_auth_for(std::slice::from_ref(&api), "api.test", "/v1/items").is_some());
        assert!(matching_auth_for(std::slice::from_ref(&api), "api.test", "/v1?a=1").is_some());
        assert!(matching_auth_for(std::slice::from_ref(&api), "api.test", "/v10/items").is_none());
        assert!(path_matches_prefix("/api/v1/users", "api/v1"));
        assert!(!path_matches_prefix("/apiv2/users", "api"));
        assert!(validate_platform_auth(&api).is_none());

        let incomplete = PlatformAuthRule { scheme: AuthScheme::Bearer, host: "a.test".into(), ..Default::default() };
        assert!(validate_platform_auth(&incomplete).is_some());
        assert!(digest_is_stale(r#"Digest realm="r", nonce="n", stale=true"#));
        assert!(!digest_is_stale(r#"Digest realm="r", nonce="n""#));
        assert_eq!(ntlm_workstation(&api), "FORGEPROXY");
    }

    #[test]
    fn auth_headers_reject_or_strip_crlf_injection() {
        let crlf_bearer = PlatformAuthRule {
            host: "api.test".into(),
            scheme: AuthScheme::Bearer,
            token: "tok\r\nX-Injected: yes".into(),
            ..Default::default()
        };
        assert_eq!(preemptive_header_entry(&crlf_bearer), None);

        let crlf_api = PlatformAuthRule {
            host: "api.test".into(),
            scheme: AuthScheme::ApiKey,
            header_name: "X-Key".into(),
            token: "val\nX-Injected: yes".into(),
            ..Default::default()
        };
        assert_eq!(preemptive_header_entry(&crlf_api), None);

        let digest = digest_authorization(
            "Digest realm=\"r\r\nX-Bad: 1\", nonce=\"n\n2\", opaque=\"o\r\n3\", qop=\"auth\"",
            "GET",
            "/path\r\nX-Uri: 1",
            "user\r\n",
            "pass",
            "cnonce\n",
            1,
        )
        .expect("digest header");
        assert!(!digest.contains(['\r', '\n', '\0']), "digest header contained CRLF: {digest:?}");

        let wire = b"GET / HTTP/1.1\r\nHost: api.test\r\n\r\n";
        assert_eq!(set_wire_header(wire, "X-Test", "ok\r\nX-Evil: 1", false), None);
        assert_eq!(set_wire_header(wire, "X-Test\r\n", "ok", false), None);
        assert_eq!(set_wire_header(wire, "X:Bad", "ok", false), None);
        let ok = set_wire_header(wire, "X-Test", "ok", false).expect("clean header");
        assert!(String::from_utf8_lossy(&ok).contains("X-Test: ok\r\n\r\n"));
    }
}
