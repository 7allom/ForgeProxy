# Decoder

The **Decoder** tab provides chained encoding, decoding, compression, hashing, HMAC, and JWT inspection tools.

## Transform Chains

Build multi-step pipelines where the output of each step feeds directly into the next:

- **Codecs (encode & decode):** URL, HTML, Base64, Base64URL, Base32, ASCII Hex, Hex, Octal, Binary, Unicode, JavaScript, CSS, Quoted-Printable, Gzip, Deflate, Zlib, and Brotli.
- **Cryptographic hashes:** MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384, and SHA3-512.
- **HMAC:** Compute keyed digests (`hmac-md5`, `hmac-sha1`, `hmac-sha256`, `hmac-sha3-256`, etc.) with a text or hexadecimal key.
- **Smart decode:** Automatically detects common encodings (URL, Base64, hex, gzip) to peel layers quickly.

You can run any transform chain from the command line with `forgeproxy decode` (see [CLI Reference](cli.md#cli-decode)).

## JWT Inspector

Switch to **Decoder > JWT Inspector** (or open it from the command palette) to inspect JSON Web Tokens:

- Color-codes the header, payload, and signature segments while preserving claim key order.
- Displays human-readable timestamps for `iat`, `nbf`, and `exp` claims.
- Verifies HMAC signatures against candidate keys and flags weak or unsigned algorithm configurations.
