# Decoder & JWT Inspector

**Decoder** (`Ctrl+Shift+E`) provides a multi-stage, byte-accurate encoding/hashing pipeline alongside an interactive **JWT Inspector** for verifying, editing, and re-signing JSON Web Tokens.

## Sub-Tabs

### 1. Transform Pipeline

Each transformation adds a new stage below the previous one while preserving exact raw bytes between stages (so binary streams such as GZIP or Brotli survive multi-step chains without UTF-8 corruption):

- **Live recomputation**: editing text (or hex pairs in the first stage's **Hex** mode) automatically recomputes every downstream stage.
- **Per-stage toolbar**:
  - **Text / Hex** toggle: non-UTF-8 outputs open in **Hex** automatically; Stage 1's **Hex** view accepts raw hex pairs (`61 64 6d` or hex dump lines) directly.
  - **Decode** / **Encode**: applies any of the 17 supported codecs (plus **Decode > JWT** to open the stage in **JWT Inspector**).
  - **Hash** / **HMAC**: computes cryptographic digests or RFC 2104 MACs. Adding an `HMAC-*` stage reveals an **HMAC key** field above the pipeline that updates downstream MAC stages as you type.
  - **Smart** (on the last stage): detects and unwraps nested encodings automatically.
  - **Copy** and `×` (deletes a stage and any stages below it, or resets the pipeline on Stage 1).
- **JWT auto-detection**: when any stage contains a compact JWT, a banner offers a one-click **Inspect JWT** jump.

#### Supported Codecs & Digests

| Category | UI Labels (`forgeproxy decode` CLI Slugs) |
| :--- | :--- |
| **Codecs** | `URL` (`url`), `HTML` (`html`), `Base64` (`base64`), `Base64URL` (`base64url`), `Base32` (`base32`), `ASCII hex` (`ascii-hex`), `Hex` (`hex`), `Octal` (`octal`), `Binary` (`binary`), `Unicode` (`unicode`), `JavaScript` (`js` / `javascript`), `CSS` (`css`), `Quoted-printable` (`quoted-printable` / `qp`), `GZIP` (`gzip`), `Raw deflate` (`deflate` / `raw-deflate`), `Zlib` (`zlib`), `Brotli` (`brotli` / `br`) — pass `<slug>-encode` or `<slug>-decode` in the CLI |
| **Hashes** | `MD5` (`md5`), `SHA` (`sha1`), `SHA-224` (`sha224`), `SHA-256` (`sha256`), `SHA-384` (`sha384`), `SHA-512` (`sha512`), `SHA3-224` (`sha3-224`), `SHA3-256` (`sha3-256`), `SHA3-384` (`sha3-384`), `SHA3-512` (`sha3-512`) — optional `-hash` suffix accepted in the CLI |
| **HMAC** | `HMAC-<Hash>` (`hmac-md5`, `hmac-sha1`, `hmac-sha256`, `hmac-sha3-256`, …) |
| **JWT** | **Decode > JWT** (`jwt-decode`) |

*(Decompression codecs enforce a 32 MiB output cap to guard against decompression bombs.)*

### 2. JWT Inspector

Open **Decoder > JWT Inspector** (or right-click a token in **Repeater** to open the inline JWT modal):

- **Color-coded token input**: highlights the Base64URL **Header**, **Payload**, and **Signature** segments; click **Use Transform input** to pull Stage 1's text or **Clear** to reset.
- **Token summary**: parses `alg`, `typ`, `kid`, standard claims (`iss`, `sub`, `aud`, `jti`), and UTC timestamps with relative age/expiry status for `exp`, `iat`, and `nbf`.
- **Verification & re-signing**:
  - **Supported algorithms**: `HS256`, `HS384`, `HS512` (shared secret), `RS256` (RSA SPKI or PKCS#1 public key to verify; PKCS#8 or PKCS#1 PEM private key to sign), `ES256` (EC P-256 SPKI public key to verify; PKCS#8 PEM private key to sign), and `none (unsigned)` (with a quick `alg: none` toggle pill).
  - **Status badge**: updates live (`Valid`, `Invalid`, `Unsupported`, `Unsigned`, or `Enter key`).
  - **Editable Header & Payload JSON**: edit claims in syntax-highlighted JSON panes (key order preserved), click **Re-sign** to update the compact token, **Reset** to revert unsaved JSON edits, or **Copy** on either JSON pane. In Repeater's inline modal, **Apply to Request** replaces the token directly in the active request tab.

## Example: Inspecting API Cursors & Webhook Signatures from the CLI

[`forgeproxy decode`](cli.md#cli-decode) chains comma-separated transforms left to right and reads stdin when neither `--input` nor `--file` is supplied:

```bash
# Unwrap a URL-encoded, Base64URL-encoded pagination cursor from http://localhost:3000/api/items
forgeproxy decode url-decode,base64url-decode \
  --input "eyJsYXN0X2lkIjoxMDAsInBhZ2UiOjJ9%0A"

# Decode a Bearer JWT into pretty-printed header and payload JSON
forgeproxy decode jwt-decode --input "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.sig"

# Compute an HMAC-SHA256 signature for a local webhook test request body
forgeproxy decode hmac-sha256 \
  --key "local-dev-webhook-secret" \
  --file webhook-body.json \
  --json
```
