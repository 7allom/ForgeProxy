# Decoder

## Recipe: Decode a Chained Token from the CLI

Chain transforms left-to-right with commas (`forgeproxy decode <chain>`). Without `--input` or `--file`, `decode` reads raw bytes from stdin so it composes cleanly in shell pipelines:

```bash
# Decode a URL-encoded, Base64-encoded JWT in one step
forgeproxy decode url-decode,base64-decode,jwt-decode \
  --input "ZXlKaGJHY2lPaUpJVXpJMU5pSXNJblI1Y0NJNklrcFhWQ0o5LmV5SnpkV0lpT2lJeE1qTTBJaXdpYm1GdFpTSTZJakV5TXpRaWZRLnNpZw%3D%3D"

# Compress and URL-encode a payload for a query parameter
echo -n '{"id":1234}' | forgeproxy decode gzip-encode,base64-encode,url-encode

# Compute an HMAC-SHA256 signature with a hex key and return JSON
forgeproxy decode hmac-sha256 --key-hex 736563726574 --input "payload-body" --json
```

## Available Transforms

| Category | Names |
| --- | --- |
| **Codecs** (`<name>-encode` / `<name>-decode`) | `url`, `html`, `base64`, `base64url`, `base32`, `ascii-hex`, `hex`, `octal`, `binary`, `unicode`, `js`, `css`, `quoted-printable`, `gzip`, `deflate`, `zlib`, `brotli` |
| **Hashes** | `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512` |
| **HMAC** (requires `--key` or `--key-hex`) | `hmac-md5`, `hmac-sha1`, `hmac-sha256`, `hmac-sha3-256`, etc. |
| **JWT** | `jwt-decode` |

## JWT Inspector (Desktop GUI)

Open **Decoder > JWT Inspector** (or press `Ctrl+K` and run **Go to Decoder > JWT Inspector**) to paste or forward a JWT:

- Color-codes the header, payload, and signature segments while preserving JSON claim key order.
- Formats numeric `iat`, `nbf`, and `exp` claims as human-readable timestamps.
- Verifies HMAC signatures against candidate keys and flags weak or `alg: none` tokens.
