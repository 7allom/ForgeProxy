# Authentication & Sessions

ForgeProxy provides several complementary mechanisms for authenticating proxied traffic, active tools (Repeater, Intruder, Scanner, Discovery), and multi-user access-control checks. All configuration lives under **Settings > Authentication** (except client TLS certificates under **Settings > Network**).

## Quick Capture from Proxy History

1. **Single-exchange capture (`Use as session…`)**: right-click any authenticated exchange in **Proxy > HTTP history** and choose **Use as session…**. ForgeProxy extracts request/response cookies, `Authorization: Bearer` tokens, Basic credentials, and common API-key/CSRF headers (`X-API-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `X-CSRF-Token`, `X-XSRF-Token`) and lets you apply them to:
   - **Project Session** (Cookie Jar + `SessionRule`),
   - **Platform Auth Rule** (applies to Proxy and all tools), or
   - **User Identity** (create new or update existing).
2. **Multi-step macro builder (`Create login macro…`)**: `Shift+click` or `Ctrl/Cmd+click` 1–8 chronological login exchanges in **Proxy > HTTP history**, right-click, and choose **Create login macro…**. ForgeProxy strips volatile headers (`Cookie`, `Host`, `Content-Length`, `Sec-Fetch-*`, etc.) and automatically correlates CSRF/auth tokens across steps into `JsonPointer`, `Header`, or `BodyRegex` extractors with `{{var}}` placeholders.

## Sign in with Browser (Interactive & Recorded CDP)

For JS SPAs, SSO/OAuth, MFA, passkeys, or CAPTCHA flows:

1. In **Settings > Authentication > Session handling** (or inside a **User identity**), click **Sign in with Browser...**.
2. Enter the start URL and optionally check **Record login steps** to capture actions into a replayable browser macro.
3. Complete sign-in in the isolated Chromium window, then click **Capture & Close**.
4. Review and apply captured `HttpOnly`/`Secure` cookies (`Network.getAllCookies`), observed `Authorization` / API-key headers (`Network.requestWillBeSent`), and `localStorage`/`sessionStorage` tokens.

### Headless CDP Replay & TOTP

When **Record login steps** is enabled, ForgeProxy saves a browser-backed `LoginMacro` (`Navigate`, `Fill`, `Click`, `WaitForSelector`, `WaitForUrl`, `WaitMs`).

- **Runtime secrets (never written to `.forge`)**: password fields are parameterized as `{{secret:password}}` (and TOTP codes as `{{totp}}` or `{totp}`, generated via pure-Rust RFC 6238 SHA-1 TOTP). Populate runtime secrets in **Settings > Authentication > Login macros** (held in memory only) or via `FORGEPROXY_SECRET_<KEY>` environment variables in the CLI.
- **Interactive fallback**: if headless replay encounters a CAPTCHA (reCAPTCHA, hCaptcha, Cloudflare Turnstile), timeout, or missing secret, ForgeProxy pauses the active Scanner/Intruder task and displays a **Re-authenticate in Browser** banner so you can sign in interactively and resume.

## Login Macros & Dry-Run Trace

Under **Settings > Authentication > Login macros**, you can create HTTP or Browser macros, or start from the **+ OAuth2 token macro** preset (`refresh_token` / `client_credentials`).

- **HTTP steps**: specify method, URL, headers, and body with `{{var}}` placeholders. Attach extractors (`JsonPointer`, `Header`, `BodyRegex`) to capture tokens into session variables.
- **Test macro**: runs the macro and populates a collapsible **Macro trace** showing each step's HTTP status, elapsed time, added cookies, extractor match outcomes, and a 512-byte response snippet.

## Session Rules, Cookie Jar & Live Proxy Sync

- **Cookie jar**: domain-, path-, and scheme-aware jar updated by `Set-Cookie` headers, `Use as session…`, `Sign in with Browser...`, and login macros.
- **Session rules**: match requests by host pattern and control where the cookie jar and macro apply (**Scanner**, **Repeater**, **Intruder**).
  - **Multiple injected headers**: each rule supports an arbitrary list of `(Header-Name, Template)` pairs (e.g., `Authorization: Bearer {{access_token}}` and `X-CSRF-Token: {{csrf}}`).
  - **Session-invalid triggers**: specify status codes (e.g., `401, 403`), `Location` substrings, or body substrings; when matched, ForgeProxy deduplicates concurrent refreshes, runs the bound `LoginMacro`, and retries the request.
- **Sync session from live Proxy traffic**: opt-in host-filtered sync that automatically ingests `Set-Cookie` headers and refreshes configured Bearer/custom token variables from live proxied traffic.
- **JWT expiry indicators**: extracted variables, Platform Auth Bearer tokens, and User Identity headers containing a JWT with an `exp` claim show a live status pill (`Valid`, `Expiring soon` within 5 minutes, or `Expired`) with a one-click **Re-run macro** button.

## Platform Authentication & Client TLS Certificates (mTLS)

- **Platform authentication** (**Settings > Authentication**, per-project overridable): per-host/path rules applied across **both** the Proxy and active tools. Supports `Basic`, `Bearer`, `API Key` (custom header name, default `X-API-Key`), `Digest` (MD5/SHA-256, `qop=auth`, `stale=true`), and `NTLMv2` (Type 1/2/3 over persistent HTTP/1.1). Toggle **Overwrite header** to replace client-supplied headers.
- **Client TLS certificates** (**Settings > Network**, per-project overridable): per-host PEM certificate chain + unencrypted private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) validated via rustls and attached to upstream TLS handshakes.

## User Identities (Multi-User Testing)

Define named **User identities** (role, static cookies/headers or a bound `LoginMacro`, plus an `Anonymous` credential-stripped identity) under **Settings > Authentication > User identities**:

- **Scanner**: automatically replays protected endpoints under each enabled secondary/anonymous identity to detect broken access control.
- **Repeater**: switch between `Primary (request as-is)`, `Anonymous (strip auth)`, and any enabled `UserIdentity` directly from the Repeater toolbar (`Identity:` dropdown, visible when identities are configured).
