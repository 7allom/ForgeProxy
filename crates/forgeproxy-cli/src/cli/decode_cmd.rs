use super::*;

// ---- decode --------------------------------------------------------------

const DECODE_USAGE: &str = "\
forgeproxy decode <transforms> [options]

Run text through a comma-separated chain of transforms, left to right.

Transforms:
  Codecs (<name>-encode / <name>-decode):
    url, html, base64, base64url, base32, ascii-hex, hex, octal, binary,
    unicode, js, css, quoted-printable, gzip, deflate, zlib, brotli
  Hashes (<name>):
    md5, sha1, sha224, sha256, sha384, sha512,
    sha3-224, sha3-256, sha3-384, sha3-512
  HMAC (hmac-<hash>, requires --key or --key-hex):
    hmac-md5, hmac-sha1, hmac-sha256, hmac-sha3-256, ...
  JWT:
    jwt-decode

For example:
  url-decode,base64-decode,jwt-decode
  gzip-encode,base64-encode,url-encode
  base64-decode,hmac-sha256 --key secret

Options:
  --input <text>         The text to transform. Without --input or --file, reads stdin.
  --file <path>          Read the input from this file instead.
  --key <text>           Secret key for hmac-<hash> transforms.
  --key-hex <hex>        Secret key as hexadecimal bytes for hmac-<hash> transforms.
  --json                 Wrap the result in a JSON envelope.
";

pub(super) fn sub_decode(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(argv, &["--input", "--file", "--key", "--key-hex"], &["--json"], &[]) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{DECODE_USAGE}");
        return EXIT_OK;
    }
    let Some(chain) = parsed.positionals.first() else {
        let _ = writeln!(err, "decode needs a transform chain: forgeproxy decode url-decode,base64-decode.");
        return EXIT_FAILED;
    };
    let transforms = match parse_transforms(chain) {
        Ok(t) => t,
        Err(e) => return refuse(err, &e),
    };
    let key: Option<Vec<u8>> = match (parsed.value("--key"), parsed.value("--key-hex")) {
        (Some(_), Some(_)) => return refuse(err, "pass either --key or --key-hex, not both."),
        (Some(k), None) => Some(k.as_bytes().to_vec()),
        (None, Some(hex)) => match crate::decoder_ops::decode(crate::decoder_ops::Codec::AsciiHex, hex.as_bytes()) {
            Some(bytes) => Some(bytes),
            None => return refuse(err, "--key-hex must be even-length hexadecimal."),
        },
        (None, None) => None,
    };
    let input: Vec<u8> = if let Some(text) = parsed.value("--input") {
        text.as_bytes().to_vec()
    } else if let Some(path) = parsed.value("--file") {
        match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => return refuse(err, &format!("Couldn't read {path}: {e}")),
        }
    } else {
        let mut buf = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf) {
            return refuse(err, &format!("Couldn't read the input: {e}"));
        }
        buf
    };

    let data = match run_chain(&transforms, input, key.as_deref()) {
        Ok(d) => d,
        Err(e) => return refuse(err, &e),
    };

    if parsed.has("--json") {
        let env = serde_json::json!({
            "transforms": transforms.iter().map(|t| t.name()).collect::<Vec<_>>(),
            "output": String::from_utf8_lossy(&data),
            "output_base64": crate::codec::base64_encode(&data, false, true),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = out.write_all(&data);
    }
    EXIT_OK
}

/// One step of a decode chain.
#[derive(Clone, Copy)]
pub(super) enum Transform {
    /// A codec, run forwards (encode) or backwards (decode).
    Codec(crate::decoder_ops::Codec, bool),
    /// A cryptographic digest formatted as lowercase hex.
    Hash(crate::decoder_ops::Hash),
    /// An RFC 2104 HMAC formatted as lowercase hex.
    Hmac(crate::decoder_ops::Hash),
    /// A JWT read into its header and payload JSON.
    JwtDecode,
}

impl Transform {
    fn name(self) -> String {
        match self {
            Transform::Codec(c, encode) => format!("{}-{}", codec_slug(c), if encode { "encode" } else { "decode" }),
            Transform::Hash(h) => hash_slug(h).to_string(),
            Transform::Hmac(h) => format!("hmac-{}", hash_slug(h)),
            Transform::JwtDecode => "jwt-decode".to_string(),
        }
    }
}

/// The command-line slug for a codec: its label, lowered, with the spaces gone.
fn codec_slug(c: crate::decoder_ops::Codec) -> &'static str {
    use crate::decoder_ops::Codec;
    match c {
        Codec::Url => "url",
        Codec::Html => "html",
        Codec::Base64 => "base64",
        Codec::Base64Url => "base64url",
        Codec::Base32 => "base32",
        Codec::AsciiHex => "ascii-hex",
        Codec::Hex => "hex",
        Codec::Octal => "octal",
        Codec::Binary => "binary",
        Codec::Unicode => "unicode",
        Codec::Js => "js",
        Codec::Css => "css",
        Codec::QuotedPrintable => "quoted-printable",
        Codec::Gzip => "gzip",
        Codec::Deflate => "deflate",
        Codec::Zlib => "zlib",
        Codec::Brotli => "brotli",
    }
}

fn codec_of_slug(slug: &str) -> Option<crate::decoder_ops::Codec> {
    use crate::decoder_ops::Codec;
    match slug {
        "javascript" => Some(Codec::Js),
        "qp" => Some(Codec::QuotedPrintable),
        "raw-deflate" => Some(Codec::Deflate),
        "br" => Some(Codec::Brotli),
        _ => Codec::ALL.into_iter().find(|c| codec_slug(*c) == slug),
    }
}

fn hash_slug(h: crate::decoder_ops::Hash) -> &'static str {
    use crate::decoder_ops::Hash;
    match h {
        Hash::Md5 => "md5",
        Hash::Sha1 => "sha1",
        Hash::Sha224 => "sha224",
        Hash::Sha256 => "sha256",
        Hash::Sha384 => "sha384",
        Hash::Sha512 => "sha512",
        Hash::Sha3_224 => "sha3-224",
        Hash::Sha3_256 => "sha3-256",
        Hash::Sha3_384 => "sha3-384",
        Hash::Sha3_512 => "sha3-512",
    }
}

fn hash_of_slug(slug: &str) -> Option<crate::decoder_ops::Hash> {
    crate::decoder_ops::Hash::ALL.into_iter().find(|h| hash_slug(*h) == slug)
}

/// Read a comma-separated chain into transforms, naming the first one that is not a transform.
pub(super) fn parse_transforms(chain: &str) -> Result<Vec<Transform>, String> {
    let mut out = Vec::new();
    for raw in chain.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(transform_of(raw).ok_or_else(|| {
            format!(
                "{raw:?} is not a transform. Each is a <codec>-encode or <codec>-decode, a hash, hmac-<hash>, or jwt-decode."
            )
        })?);
    }
    if out.is_empty() {
        return Err("the transform chain is empty.".to_string());
    }
    Ok(out)
}

/// Run `input` through a chain of transforms, naming the step that could not be done.
pub(super) fn run_chain(transforms: &[Transform], input: Vec<u8>, key: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut data = input;
    for (n, t) in transforms.iter().enumerate() {
        data = apply_transform(*t, &data, key).map_err(|e| format!("step {} ({}): {e}", n + 1, t.name()))?;
    }
    Ok(data)
}

fn transform_of(name: &str) -> Option<Transform> {
    let lowered = name.to_ascii_lowercase();
    let name = lowered.as_str();
    if name == "jwt-decode" {
        return Some(Transform::JwtDecode);
    }
    if let Some(rest) = name.strip_prefix("hmac-") {
        return hash_of_slug(rest).map(Transform::Hmac);
    }
    if let Some(h) = hash_of_slug(name.strip_suffix("-hash").unwrap_or(name)) {
        return Some(Transform::Hash(h));
    }
    let (slug, encode) = if let Some(s) = name.strip_suffix("-encode") {
        (s, true)
    } else {
        (name.strip_suffix("-decode")?, false)
    };
    let codec = codec_of_slug(slug)?;
    Some(Transform::Codec(codec, encode))
}

fn apply_transform(t: Transform, data: &[u8], key: Option<&[u8]>) -> Result<Vec<u8>, String> {
    match t {
        Transform::Codec(c, true) => Ok(crate::decoder_ops::encode(c, data)),
        Transform::Codec(c, false) => {
            crate::decoder_ops::decode(c, data).ok_or_else(|| format!("the input is not valid {}", c.label()))
        }
        Transform::Hash(h) => Ok(crate::decoder_ops::hash(h, data)),
        Transform::Hmac(h) => {
            let k = key.ok_or_else(|| "requires a key (pass --key <text> or --key-hex <hex>)".to_string())?;
            Ok(crate::decoder_ops::hmac(h, k, data))
        }
        Transform::JwtDecode => {
            let token = String::from_utf8_lossy(data);
            let parts = crate::codec::parse_jwt_detailed(&token)?;
            let value = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap_or(serde_json::Value::Null);
            let combined = serde_json::json!({ "header": value(&parts.header_json), "payload": value(&parts.payload_json) });
            Ok(serde_json::to_string_pretty(&combined).unwrap_or_default().into_bytes())
        }
    }
}

