//! JWT signature verification, re-signing, and token extraction helpers.
//!
//! Supports:
//! - `HS256`, `HS384`, `HS512` (shared secret via [`crate::decoder_ops::hmac_raw`])
//! - `RS256` (PEM public/private keys via `rsa` PKCS#1 v1.5 + SHA-256)
//! - `ES256` (PEM PKCS#8 private key or SPKI public key via `ring` P-256 + SHA-256)
//! - Explicit unsigned `alg: "none"` tokens for security testing.

use std::ops::Range;

use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING,
};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::sha2::{Digest, Sha256};

use crate::codec;
use crate::decoder_ops::{self, Hash};

/// Standard RFC 5480 DER prefix for an EC P-256 (`prime256v1`) SubjectPublicKeyInfo
/// wrapping a 65-byte uncompressed point (`0x04 || X || Y`).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, // SEQUENCE (89 bytes)
    0x30, 0x13, // SEQUENCE (19 bytes)
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // OID 1.2.840.10045.2.1 (id-ecPublicKey)
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // OID 1.2.840.10045.3.1.7 (prime256v1)
    0x03, 0x42, 0x00, // BIT STRING (66 bytes, 0 unused bits)
];

/// Supported JWT signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlg {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Es256,
    None,
}

impl JwtAlg {
    pub const ALL: [JwtAlg; 6] = [
        JwtAlg::Hs256,
        JwtAlg::Hs384,
        JwtAlg::Hs512,
        JwtAlg::Rs256,
        JwtAlg::Es256,
        JwtAlg::None,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            JwtAlg::Hs256 => "HS256",
            JwtAlg::Hs384 => "HS384",
            JwtAlg::Hs512 => "HS512",
            JwtAlg::Rs256 => "RS256",
            JwtAlg::Es256 => "ES256",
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
            "RS256" => Some(JwtAlg::Rs256),
            "ES256" => Some(JwtAlg::Es256),
            _ => None,
        }
    }

    pub fn needs_key(self) -> bool {
        !matches!(self, JwtAlg::None)
    }

    pub fn is_asymmetric(self) -> bool {
        matches!(self, JwtAlg::Rs256 | JwtAlg::Es256)
    }

    fn hmac_hash(self) -> Option<Hash> {
        match self {
            JwtAlg::Hs256 => Some(Hash::Sha256),
            JwtAlg::Hs384 => Some(Hash::Sha384),
            JwtAlg::Hs512 => Some(Hash::Sha512),
            JwtAlg::Rs256 | JwtAlg::Es256 | JwtAlg::None => None,
        }
    }
}

/// Outcome of verifying a JWT's signature against a provided secret or PEM key.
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
            JwtVerifyStatus::NeedsKey { .. } => "Enter key",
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

/// Decode the first PEM block in `pem`, returning its label and DER bytes.
fn decode_pem_der(pem: &str) -> Result<(String, Vec<u8>), String> {
    let trimmed = pem.trim();
    let begin_marker = "-----BEGIN ";
    let begin_start = trimmed
        .find(begin_marker)
        .ok_or_else(|| "Missing PEM -----BEGIN ...----- header.".to_string())?;
    let label_start = begin_start + begin_marker.len();
    let label_end_rel = trimmed[label_start..]
        .find("-----")
        .ok_or_else(|| "Malformed PEM BEGIN header.".to_string())?;
    let label = trimmed[label_start..label_start + label_end_rel]
        .trim()
        .to_string();
    let body_start = label_start + label_end_rel + 5;
    let end_marker = format!("-----END {label}-----");
    let end_rel = trimmed[body_start..]
        .find(&end_marker)
        .ok_or_else(|| format!("Missing PEM {end_marker} footer."))?;
    let b64_body: String = trimmed[body_start..body_start + end_rel]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if b64_body.is_empty() {
        return Err("PEM block body is empty.".into());
    }
    Ok((label, codec::base64_decode(&b64_body)))
}

fn parse_rsa_private_key(pem: &str) -> Result<rsa::PrivateKey, String> {
    let trimmed = pem.trim();
    if trimmed.contains("BEGIN PRIVATE KEY") {
        return rsa::PrivateKey::from_pkcs8_pem(trimmed)
            .map_err(|e| format!("Invalid PKCS#8 RSA private key PEM: {e}"));
    }
    if trimmed.contains("BEGIN RSA PRIVATE KEY") {
        return rsa::PrivateKey::from_pkcs1_pem(trimmed)
            .map_err(|e| format!("Invalid PKCS#1 RSA private key PEM: {e}"));
    }
    Err("Expected an RSA PEM private key (PKCS#8 or PKCS#1).".into())
}

fn parse_rsa_public_key(pem: &str) -> Result<rsa::PublicKey, String> {
    let trimmed = pem.trim();
    if trimmed.contains("BEGIN PUBLIC KEY") {
        return rsa::PublicKey::from_public_key_pem(trimmed)
            .map_err(|e| format!("Invalid SPKI RSA public key PEM: {e}"));
    }
    if trimmed.contains("BEGIN RSA PUBLIC KEY") {
        return rsa::PublicKey::from_pkcs1_pem(trimmed)
            .map_err(|e| format!("Invalid PKCS#1 RSA public key PEM: {e}"));
    }
    if trimmed.contains("PRIVATE KEY") {
        return parse_rsa_private_key(trimmed).map(|sk| sk.to_public_key());
    }
    Err("Expected an RSA PEM public key (SPKI or PKCS#1) or private key.".into())
}

fn parse_p256_private_key(pem: &str) -> Result<EcdsaKeyPair, String> {
    let (label, der) = decode_pem_der(pem)?;
    if label != "PRIVATE KEY" {
        return Err(
            "Expected a PKCS#8 EC P-256 private key PEM (-----BEGIN PRIVATE KEY-----).".into(),
        );
    }
    let rng = SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
        .map_err(|_| "Invalid PKCS#8 EC P-256 private key PEM.".to_string())
}

fn parse_p256_public_key_bytes(pem: &str) -> Result<Vec<u8>, String> {
    let (label, der) = decode_pem_der(pem)?;
    match label.as_str() {
        "PUBLIC KEY" => {
            if der.len() == 91 && der.starts_with(&P256_SPKI_PREFIX) && der[26] == 0x04 {
                Ok(der[26..].to_vec())
            } else {
                Err("Expected an uncompressed EC P-256 SPKI public key PEM.".into())
            }
        }
        "PRIVATE KEY" => {
            let pair = parse_p256_private_key(pem)?;
            Ok(pair.public_key().as_ref().to_vec())
        }
        _ => Err(
            "Expected an EC P-256 public key PEM (-----BEGIN PUBLIC KEY-----) or PKCS#8 private key."
                .into(),
        ),
    }
}

/// Verify a JWT's signature against `key` (shared secret for `HS*`, PEM key for `RS256`/`ES256`).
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
    if key.is_empty() || (alg.is_asymmetric() && key.trim().is_empty()) {
        return JwtVerifyStatus::NeedsKey { alg };
    }
    let Some(sig) = codec::base64url_decode(&parts.signature_raw) else {
        return JwtVerifyStatus::Invalid {
            alg,
            reason: "Signature is not valid Base64URL.".into(),
        };
    };
    let signing_input = format!("{}.{}", parts.header_raw, parts.payload_raw);

    if let Some(hash) = alg.hmac_hash() {
        let expected = decoder_ops::hmac_raw(hash, key.as_bytes(), signing_input.as_bytes());
        return if constant_time_eq(&expected, &sig) {
            JwtVerifyStatus::Valid { alg }
        } else {
            JwtVerifyStatus::Invalid {
                alg,
                reason: "HMAC signature does not match the provided secret.".into(),
            }
        };
    }

    match alg {
        JwtAlg::Rs256 => {
            let pub_key = match parse_rsa_public_key(key) {
                Ok(k) => k,
                Err(reason) => return JwtVerifyStatus::Invalid { alg, reason },
            };
            let digest = Sha256::digest(signing_input.as_bytes());
            match pub_key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &sig) {
                Ok(()) => JwtVerifyStatus::Valid { alg },
                Err(_) => JwtVerifyStatus::Invalid {
                    alg,
                    reason: "RS256 signature does not match the provided key.".into(),
                },
            }
        }
        JwtAlg::Es256 => {
            let pub_bytes = match parse_p256_public_key_bytes(key) {
                Ok(b) => b,
                Err(reason) => return JwtVerifyStatus::Invalid { alg, reason },
            };
            if sig.len() != 64 {
                return JwtVerifyStatus::Invalid {
                    alg,
                    reason: format!(
                        "ES256 signature must be 64 raw bytes (r||s); got {}.",
                        sig.len()
                    ),
                };
            }
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pub_bytes);
            match verifier.verify(signing_input.as_bytes(), &sig) {
                Ok(()) => JwtVerifyStatus::Valid { alg },
                Err(_) => JwtVerifyStatus::Invalid {
                    alg,
                    reason: "ES256 signature does not match the provided key.".into(),
                },
            }
        }
        _ => JwtVerifyStatus::Unsigned,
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

    if alg == JwtAlg::None {
        return Ok(format!("{signing_input}."));
    }

    if let Some(hash) = alg.hmac_hash() {
        if key.is_empty() {
            return Err(format!("Enter a shared secret to sign with {}.", alg.as_str()));
        }
        let mac = decoder_ops::hmac_raw(hash, key.as_bytes(), signing_input.as_bytes());
        return Ok(format!("{signing_input}.{}", codec::base64url_encode(&mac)));
    }

    match alg {
        JwtAlg::Rs256 => {
            if key.trim().is_empty() {
                return Err("Paste an RSA private key (PEM) to sign with RS256.".into());
            }
            let priv_key = parse_rsa_private_key(key)?;
            let digest = Sha256::digest(signing_input.as_bytes());
            let sig = priv_key
                .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
                .map_err(|e| format!("RS256 signing failed: {e}"))?;
            Ok(format!("{signing_input}.{}", codec::base64url_encode(&sig)))
        }
        JwtAlg::Es256 => {
            if key.trim().is_empty() {
                return Err(
                    "Paste an EC P-256 PKCS#8 private key (PEM) to sign with ES256.".into(),
                );
            }
            let pair = parse_p256_private_key(key)?;
            let rng = SystemRandom::new();
            let sig = pair
                .sign(&rng, signing_input.as_bytes())
                .map_err(|_| "ES256 signing failed.".to_string())?;
            Ok(format!(
                "{signing_input}.{}",
                codec::base64url_encode(sig.as_ref())
            ))
        }
        _ => Ok(format!("{signing_input}.")),
    }
}

/// Helper used by tests and diagnostics to encode raw P-256 uncompressed public key bytes as SPKI PEM.
#[cfg(test)]
fn encode_p256_spki_pem(uncompressed_point: &[u8]) -> String {
    let mut der = Vec::with_capacity(P256_SPKI_PREFIX.len() + uncompressed_point.len());
    der.extend_from_slice(&P256_SPKI_PREFIX);
    der.extend_from_slice(uncompressed_point);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        codec::base64_encode(&der, false, true)
    )
}

#[cfg(test)]
fn encode_pkcs8_pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        codec::base64_encode(der, false, true)
    )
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
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    const SAMPLE_HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;
    const SAMPLE_PAYLOAD: &str = r#"{"sub":"1234567890","name":"Jane Doe","iat":1516239022}"#;
    const SAMPLE_SECRET: &str = "your-256-bit-secret";
    // Canonical RFC 7519 / jwt.io HS256 test vector.
    const KNOWN_HS256_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    fn tamper_payload(token: &str) -> String {
        let mut parts: Vec<String> = token.split('.').map(String::from).collect();
        parts[1] = codec::base64url_encode(br#"{"sub":"1234567890","name":"Admin","iat":1516239022}"#);
        parts.join(".")
    }

    fn gen_rsa_pem_pair(bits: usize) -> (String, String) {
        let mut rng = rand::rng();
        let sk = rsa::PrivateKey::new(&mut rng, bits).expect("test RSA keygen");
        let pk = sk.to_public_key();
        let sk_pem = sk.to_pkcs8_pem(LineEnding::LF).expect("encode RSA priv PEM").to_string();
        let pk_pem = pk.to_public_key_pem(LineEnding::LF).expect("encode RSA pub PEM");
        (sk_pem, pk_pem)
    }

    fn gen_es256_pem_pair() -> (String, String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("test ES256 keygen");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("parse generated ES256 key");
        (
            encode_pkcs8_pem(pkcs8.as_ref()),
            encode_p256_spki_pem(pair.public_key().as_ref()),
        )
    }

    #[test]
    fn verify_known_valid_hs256_token() {
        assert_eq!(
            verify_jwt(KNOWN_HS256_TOKEN, SAMPLE_SECRET),
            JwtVerifyStatus::Valid { alg: JwtAlg::Hs256 }
        );
        assert_eq!(
            verify_jwt(&format!("Bearer {KNOWN_HS256_TOKEN}"), SAMPLE_SECRET),
            JwtVerifyStatus::Valid { alg: JwtAlg::Hs256 }
        );
    }

    #[test]
    fn verify_tampered_payload_fails() {
        let tampered = tamper_payload(KNOWN_HS256_TOKEN);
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
    fn rs256_verify_tamper_wrong_key_and_round_trip() {
        let (sk_pem, pk_pem) = gen_rsa_pem_pair(1024);
        let (_, wrong_pk_pem) = gen_rsa_pem_pair(1024);

        let token = resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Rs256, &sk_pem).unwrap();
        let parsed = codec::parse_jwt(&token).unwrap();
        assert_eq!(parsed.alg.as_deref(), Some("RS256"));

        // Valid verification with matching public key and private key.
        assert_eq!(
            verify_jwt(&token, &pk_pem),
            JwtVerifyStatus::Valid { alg: JwtAlg::Rs256 }
        );
        assert_eq!(
            verify_jwt(&token, &sk_pem),
            JwtVerifyStatus::Valid { alg: JwtAlg::Rs256 }
        );
        // Needs key when blank.
        assert_eq!(
            verify_jwt(&token, "  "),
            JwtVerifyStatus::NeedsKey { alg: JwtAlg::Rs256 }
        );
        // Tampered payload fails.
        assert!(matches!(
            verify_jwt(&tamper_payload(&token), &pk_pem),
            JwtVerifyStatus::Invalid { alg: JwtAlg::Rs256, .. }
        ));
        // Wrong public key fails.
        assert!(matches!(
            verify_jwt(&token, &wrong_pk_pem),
            JwtVerifyStatus::Invalid { alg: JwtAlg::Rs256, .. }
        ));
        // Re-signing with public key fails with descriptive error.
        assert!(resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Rs256, &pk_pem).is_err());
    }

    #[test]
    fn es256_verify_tamper_wrong_key_and_round_trip() {
        let (sk_pem, pk_pem) = gen_es256_pem_pair();
        let (_, wrong_pk_pem) = gen_es256_pem_pair();

        let token = resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Es256, &sk_pem).unwrap();
        let parsed = codec::parse_jwt(&token).unwrap();
        assert_eq!(parsed.alg.as_deref(), Some("ES256"));
        assert_eq!(parsed.signature_len, 64);

        // Valid verification with matching SPKI public key and PKCS#8 private key.
        assert_eq!(
            verify_jwt(&token, &pk_pem),
            JwtVerifyStatus::Valid { alg: JwtAlg::Es256 }
        );
        assert_eq!(
            verify_jwt(&token, &sk_pem),
            JwtVerifyStatus::Valid { alg: JwtAlg::Es256 }
        );
        // Needs key when blank.
        assert_eq!(
            verify_jwt(&token, ""),
            JwtVerifyStatus::NeedsKey { alg: JwtAlg::Es256 }
        );
        // Tampered payload fails.
        assert!(matches!(
            verify_jwt(&tamper_payload(&token), &pk_pem),
            JwtVerifyStatus::Invalid { alg: JwtAlg::Es256, .. }
        ));
        // Wrong public key fails.
        assert!(matches!(
            verify_jwt(&token, &wrong_pk_pem),
            JwtVerifyStatus::Invalid { alg: JwtAlg::Es256, .. }
        ));
        // Re-signing with public key fails with descriptive error.
        assert!(resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Es256, &pk_pem).is_err());
    }

    #[test]
    fn verify_unsupported_algorithms() {
        let payload = codec::base64url_encode(br#"{"sub":"u1"}"#);
        for alg in ["PS256", "RS384", "ES384"] {
            let header =
                codec::base64url_encode(format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#).as_bytes());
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
            JwtVerifyStatus::Unsupported {
                alg: "missing".into()
            }
        );
    }

    #[test]
    fn resign_rejects_invalid_json_or_missing_secret() {
        assert!(resign_jwt("{not json", SAMPLE_PAYLOAD, JwtAlg::Hs256, "k").is_err());
        assert!(resign_jwt(SAMPLE_HEADER, "[]", JwtAlg::Hs256, "k").is_err());
        assert!(resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Hs256, "").is_err());
        assert!(resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Rs256, "").is_err());
        assert!(resign_jwt(SAMPLE_HEADER, SAMPLE_PAYLOAD, JwtAlg::Es256, "").is_err());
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
