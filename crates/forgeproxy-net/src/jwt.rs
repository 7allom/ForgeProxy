//! JWT signature verification, re-signing, and token extraction helpers.
//!
//! Supports `HS256`, `HS384`, `HS512` (via [`crate::decoder_ops::hmac_raw`]) and
//! explicit unsigned `alg: "none"` tokens for security testing.
//! Asymmetric algorithms (`RS256`, `ES256`, etc.) are reported as
//! [`JwtVerifyStatus::Unsupported`] because the workspace does not enable
//! `rsa/pkcs1v15` or expose `ring`/`p256` as direct dependencies.

use std::ops::Range;

use crate::codec;
use crate::decoder_ops::{self, Hash};

/// Supported JWT signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlg {
    Hs256,
    Hs384,
    Hs512,
    None,
}

impl JwtAlg {
    pub const ALL: [JwtAlg; 4] = [
        JwtAlg::Hs256,
        JwtAlg::Hs384,
        JwtAlg::Hs512,
        JwtAlg::None,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            JwtAlg::Hs256 => "HS256",
            JwtAlg::Hs384 => "HS384",
            JwtAlg::Hs512 => "HS512",
            JwtAlg::None => "none",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            JwtAlg::None => "none (unsigned)",
            other => other.as_str(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            return Some(JwtAlg::None);
        }
        match trimmed {
            "HS256" => Some(JwtAlg::Hs256),
            "HS384" => Some(JwtAlg::Hs384),
            "HS512" => Some(JwtAlg::Hs512),
            _ => None,
        }
    }

    pub fn needs_key(self) -> bool {
        !matches!(self, JwtAlg::None)
    }

    fn hmac_hash(self) -> Option<Hash> {
        match self {
            JwtAlg::Hs256 => Some(Hash::Sha256),
            JwtAlg::Hs384 => Some(Hash::Sha384),
            JwtAlg::Hs512 => Some(Hash::Sha512),
            JwtAlg::None => None,
        }
    }
}

/// Outcome of verifying a JWT's signature against a provided shared secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtVerifyStatus {
    Valid { alg: JwtAlg },
    Invalid { alg: JwtAlg, reason: String },
    Unsupported { alg: String },
    Unsigned,
    NeedsKey { alg: JwtAlg },
}

impl JwtVerifyStatus {
    /// Short pill label suitable for status badges.
    pub fn badge_label(&self) -> &'static str {
        match self {
            JwtVerifyStatus::Valid { .. } => "Valid",
            JwtVerifyStatus::Invalid { .. } => "Invalid",
            JwtVerifyStatus::Unsupported { .. } => "Unsupported",
            JwtVerifyStatus::Unsigned => "Unsigned",
            JwtVerifyStatus::NeedsKey { .. } => "Enter secret",
        }
    }
}

/// Constant-time byte-slice equality comparison (used for HMAC verification).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a JWT's signature against `key` (shared secret for `HS256`/`HS384`/`HS512`).
pub fn verify_jwt(token: &str, key: &str) -> JwtVerifyStatus {
    let parts = match codec::parse_jwt_detailed(token) {
        Ok(p) => p,
        Err(reason) => {
            return JwtVerifyStatus::Unsupported {
                alg: format!("invalid token: {reason}"),
            };
        }
    };
    let Some(alg_name) = parts.alg.as_deref() else {
        return JwtVerifyStatus::Unsupported {
            alg: "missing".into(),
        };
    };
    let Some(alg) = JwtAlg::parse(alg_name) else {
        return JwtVerifyStatus::Unsupported {
            alg: alg_name.to_string(),
        };
    };
    if alg == JwtAlg::None {
        return JwtVerifyStatus::Unsigned;
    }
    if key.is_empty() {
        return JwtVerifyStatus::NeedsKey { alg };
    }
    let Some(sig) = codec::base64url_decode(&parts.signature_raw) else {
        return JwtVerifyStatus::Invalid {
            alg,
            reason: "Signature is not valid Base64URL.".into(),
        };
    };
    let Some(hash) = alg.hmac_hash() else {
        return JwtVerifyStatus::Unsigned;
    };
    let signing_input = format!("{}.{}", parts.header_raw, parts.payload_raw);
    let expected = decoder_ops::hmac_raw(hash, key.as_bytes(), signing_input.as_bytes());
    if constant_time_eq(&expected, &sig) {
        JwtVerifyStatus::Valid { alg }
    } else {
        JwtVerifyStatus::Invalid {
            alg,
            reason: "HMAC signature does not match the provided secret.".into(),
        }
    }
}

/// Build and sign (or produce an unsigned `alg: "none"`) compact JWT from editable JSON strings.
///
/// Updates the header's `"alg"` field to match `alg` while preserving other header and payload
/// claims in order.
pub fn resign_jwt(
    header_json: &str,
    payload_json: &str,
    alg: JwtAlg,
    key: &str,
) -> Result<String, String> {
    let mut header: serde_json::Value = serde_json::from_str(header_json)
        .map_err(|e| format!("Invalid header JSON: {e}"))?;
    let header_obj = header
        .as_object_mut()
        .ok_or_else(|| "Header must be a JSON object.".to_string())?;
    let payload: serde_json::Value = serde_json::from_str(payload_json)
        .map_err(|e| format!("Invalid payload JSON: {e}"))?;
    if !payload.is_object() {
        return Err("Payload must be a JSON object.".into());
    }

    header_obj.insert(
        "alg".to_string(),
        serde_json::Value::String(alg.as_str().to_string()),
    );

    let header_bytes =
        serde_json::to_vec(&header).map_err(|e| format!("Failed to encode header JSON: {e}"))?;
    let payload_bytes =
        serde_json::to_vec(&payload).map_err(|e| format!("Failed to encode payload JSON: {e}"))?;
    let signing_input = format!(
        "{}.{}",
        codec::base64url_encode(&header_bytes),
        codec::base64url_encode(&payload_bytes)
    );

    let Some(hash) = alg.hmac_hash() else {
        return Ok(format!("{signing_input}."));
    };
    if key.is_empty() {
        return Err(format!("Enter a shared secret to sign with {}.", alg.as_str()));
    }
    let mac = decoder_ops::hmac_raw(hash, key.as_bytes(), signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", codec::base64url_encode(&mac)))
}

fn is_jwt_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=')
}

/// Locate the first Bearer or standalone JWT in an HTTP request/response message.
///
/// Prefers `Authorization: Bearer <jwt>` headers, then falls back to scanning the message
/// (bounded to the first 128 KiB) for any dot-separated token accepted by [`codec::is_jwt`].
/// Returns the exact byte range of the raw token (excluding `"Bearer "`) and a copy of it.
pub fn extract_jwt_in_text(text: &str) -> Option<(Range<usize>, String)> {
    const MAX_SCAN: usize = 128 * 1024;
    let scan_end = if text.len() <= MAX_SCAN {
        text.len()
    } else {
        let mut end = MAX_SCAN;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        end
    };
    let slice = &text[..scan_end];

    // 1. Prefer Authorization: Bearer <jwt>
    let mut offset = 0usize;
    for raw_line in slice.split('\n') {
        let line_len = raw_line.len();
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let val_start = offset + name.len() + 1;
                let trimmed_lead = val.len() - val.trim_start().len();
                let after_colon = val.trim_start();
                let bearer_len = if after_colon
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                {
                    7
                } else {
                    0
                };
                if bearer_len > 0 {
                    let after_bearer = &after_colon[bearer_len..];
                    let lead2 = after_bearer.len() - after_bearer.trim_start().len();
                    let tok = after_bearer.trim_start().trim_end();
                    let start = val_start + trimmed_lead + bearer_len + lead2;
                    let end = start + tok.len();
                    if tok.len() >= 16 && codec::is_jwt(tok) {
                        return Some((start..end, tok.to_string()));
                    }
                }
            }
        }
        offset += line_len + 1;
    }

    // 2. Fallback: scan token-like runs (handles Cookie headers, custom headers, JSON bodies).
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_jwt_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_jwt_token_byte(bytes[i]) {
            i += 1;
        }
        let cand = &slice[start..i];
        if cand.len() >= 16
            && cand.len() < 64 * 1024
            && cand.bytes().filter(|&b| b == b'.').count() == 2
            && codec::is_jwt(cand)
        {
            return Some((start..i, cand.to_string()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;
    const SAMPLE_PAYLOAD: &str = r#"{"sub":"1234567890","name":"Jane Doe","iat":1516239022}"#;
    const SAMPLE_SECRET: &str = "your-256-bit-secret";
    // Canonical RFC 7519 / jwt.io HS256 test vector.
    const KNOWN_HS256_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    #[test]
    fn verify_known_valid_hs256_token() {
        assert_eq!(
            verify_jwt(KNOWN_HS256_TOKEN, SAMPLE_SECRET),
            JwtVerifyStatus::Valid { alg: JwtAlg::Hs256 }
        );
        // Also accepts leading "Bearer " prefix.
        assert_eq!(
            verify_jwt(&format!("Bearer {KNOWN_HS256_TOKEN}"), SAMPLE_SECRET),
            JwtVerifyStatus::Valid { alg: JwtAlg::Hs256 }
        );
    }

    #[test]
    fn verify_tampered_payload_fails() {
        let parts: Vec<&str> = KNOWN_HS256_TOKEN.split('.').collect();
        let tampered_payload =
            codec::base64url_encode(br#"{"sub":"1234567890","name":"Admin","iat":1516239022}"#);
        let tampered = format!("{}.{tampered_payload}.{}", parts[0], parts[2]);
        assert!(matches!(
            verify_jwt(&tampered, SAMPLE_SECRET),
            JwtVerifyStatus::Invalid { alg: JwtAlg::Hs256, .. }
        ));
    }

    #[test]
    fn verify_secret_mismatch_fails() {
        assert!(matches!(
            verify_jwt(KNOWN_HS256_TOKEN, "wrong-secret"),
            JwtVerifyStatus::Invalid { alg: JwtAlg::Hs256, .. }
        ));
        assert_eq!(
            verify_jwt(KNOWN_HS256_TOKEN, ""),
            JwtVerifyStatus::NeedsKey { alg: JwtAlg::Hs256 }
        );
    }

    #[test]
    fn resign_round_trip_hmac_variants() {
        for alg in [JwtAlg::Hs256, JwtAlg::Hs384, JwtAlg::Hs512] {
            let token = resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, alg, "top-secret-key").unwrap();
            let parsed = codec::parse_jwt(&token).unwrap();
            assert_eq!(parsed.alg.as_deref(), Some(alg.as_str()));
            assert_eq!(
                verify_jwt(&token, "top-secret-key"),
                JwtVerifyStatus::Valid { alg }
            );
            assert!(matches!(
                verify_jwt(&token, "different-key"),
                JwtVerifyStatus::Invalid { alg: got, .. } if got == alg
            ));
        }
    }

    #[test]
    fn resign_and_verify_alg_none() {
        let token = resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::None, "").unwrap();
        assert!(token.ends_with('.'), "unsigned JWT must end with empty signature dot");
        let parsed = codec::parse_jwt(&token).unwrap();
        assert_eq!(parsed.alg.as_deref(), Some("none"));
        assert_eq!(parsed.signature_len, 0);
        assert_eq!(verify_jwt(&token, ""), JwtVerifyStatus::Unsigned);
        assert_eq!(verify_jwt(&token, "ignored-key"), JwtVerifyStatus::Unsigned);
    }

    #[test]
    fn verify_unsupported_algorithms() {
        let payload = codec::base64url_encode(br#"{"sub":"u1"}"#);
        for alg in ["RS256", "ES256", "PS256"] {
            let header = codec::base64url_encode(format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#).as_bytes());
            let token = format!("{header}.{payload}.AAAA");
            assert_eq!(
                verify_jwt(&token, "any"),
                JwtVerifyStatus::Unsupported { alg: alg.into() }
            );
        }

        let no_alg_header = codec::base64url_encode(br#"{"typ":"JWT"}"#);
        let no_alg_token = format!("{no_alg_header}.{payload}.AAAA");
        assert_eq!(
            verify_jwt(&no_alg_token, "any"),
            JwtVerifyStatus::Unsupported { alg: "missing".into() }
        );
    }

    #[test]
    fn resign_rejects_invalid_json_or_missing_secret() {
        assert!(resign_jwt("{not json", SAMPLE_PAYLOAD, JwtAlg::Hs256, "k").is_err());
        assert!(resign_jwt(SAMPLE_HEADER, "[]", JwtAlg::Hs256, "k").is_err());
        assert!(resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Hs256, "").is_err());
    }

    #[test]
    fn extract_jwt_finds_bearer_and_body_tokens() {
        let req = format!(
            "GET /api/me HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer {KNOWN_HS256_TOKEN}\r\n\r\n"
        );
        let (range, tok) = extract_jwt_in_text(&req).expect("should find bearer JWT");
        assert_eq!(tok, KNOWN_HS256_TOKEN);
        assert_eq!(&req[range], KNOWN_HS256_TOKEN);

        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"access_token\":\"{KNOWN_HS256_TOKEN}\"}}"
        );
        let (r2, tok2) = extract_jwt_in_text(&resp).expect("should find JSON body JWT");
        assert_eq!(tok2, KNOWN_HS256_TOKEN);
        assert_eq!(&resp[r2], KNOWN_HS256_TOKEN);

        assert!(extract_jwt_in_text("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nhello").is_none());
    }

    #[test]
    fn constant_time_eq_checks_length_and_contents() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
