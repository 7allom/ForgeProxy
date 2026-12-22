# Command-Line Interface

Every ForgeProxy subcommand runs headlessly without a display server and accepts `-h` / `--help`. When invoked without a subcommand, `forgeproxy` launches the desktop GUI.

```text
forgeproxy [<subcommand>] [options] [<project.forge>]
```

Valued flags accept either `--flag value` or `--flag=value`. Pass `--` to treat remaining positional arguments literally.

## Exit Codes & Environment Variables

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Requested command completed cleanly. |
| `1` | Invalid command-line arguments, file/network I/O failure, or aborted run. |
| `2` | `--fail-on-findings` or `--fail-on` matched reported findings, or `forgeproxy docs` was given an unknown page slug. |

| Environment Variable | Purpose |
| :--- | :--- |
| `FORGEPROXY_CONFIG_DIR` | Override the configuration directory (`settings.json`, `ca.crt`, `ca.key`), equivalent to `--config <dir>`. |
| `FORGEPROXY_LOGIN_PASSWORD` | Supply the login password for `forgeproxy scan --login-user` without exposing it in `argv` or shell history. |
| `FORGEPROXY_SECRET_<KEY>` | Supply runtime macro secrets (`{{secret:<key>}}`) in memory during headless session/macro replay. |

## Desktop Launch Options (No Subcommand)

| Flag | Description |
| :--- | :--- |
| `<project.forge>` / `--project <path>` | Open or create this `.forge` project file at startup. |
| `--config <dir>` | Read and write `settings.json` and Root CA files in `<dir>` instead of the default config folder. |
| `--bind <host>` | Listen for proxy traffic on `<host>` instead of the saved bind address. |
| `--port <1-65535>` | Listen on `<port>` instead of the saved proxy port. |
| `--target <url>` | Pre-fill the **Automation > External tools** target bar on startup. |
| `--tab <name>` | Open directly on the named workspace tab (`dashboard`, `proxy`, `target`, `repeater`, `intruder`, `interactor`, `sequencer`, `decoder`, `comparer`, `organizer`, `automation`). |
| `--light` | Start in the Light Workstation theme. |
| `--query <expr>` | Filter traffic in `--project` using the search query language, print matching entries as tab-separated rows, and exit without opening the GUI. |
| `--screenshot <path>` | Render a few frames, write a PNG screenshot of the window to `<path>`, and exit. |
| `-h`, `--help` | Print top-level usage text and exit. |
| `-V`, `--version` | Print the binary version and exit. |

---

## `scan` {#cli-scan}

Crawl and audit a target URL—or audit a single raw HTTP request—and optionally gate CI pipelines on newly introduced findings.

```bash
forgeproxy scan <url> [options]
forgeproxy scan --req <file> [<url>] [options]
```

| Flag | Description |
| :--- | :--- |
| `--req <path>` | Audit this raw HTTP request file instead of sending `GET <url>`. |
| `--crawl` | Follow same-site links rather than auditing only the entry URL. |
| `--profile <name>` | Apply a named scan profile (`Standard`, `Quick Passive`, `Thorough Audit`, or a custom profile from `--project`). Explicit flags override profile fields. |
| `--intensity <level>` | Audit intensity: `passive`, `light`, `standard` (default), or `thorough`. |
| `--login-user <name>` | Submit credentials to the first discovered login form and verify session rotation. |
| `--login-password <pw>` | Password for `--login-user` (prefer `FORGEPROXY_LOGIN_PASSWORD` or `--login-password-file`). |
| `--login-password-file <p>` | Read the form-login password from `<p>` (trailing newline trimmed). |
| `--login-url <url>` | Explicit login page URL to authenticate against before crawling. |
| `--login-in-indicator <s>` | Substring expected in responses when authenticated. |
| `--login-out-indicator <s>` | Substring indicating session expiry and triggering automatic re-login. |
| `--header "Name: value"` | Attach an extra HTTP header to every scan request (repeatable). |
| `--cookie <cookies>` | Seed initial cookies (`"a=1; b=2"`). |
| `--include <prefix>` | Add a scope include URL prefix rule (repeatable). |
| `--exclude <prefix>` | Add a scope exclude URL prefix rule (repeatable). |
| `--proxy <url>` | Route scan traffic through an upstream `http://` or `socks5://` proxy. |
| `--insecure` | Skip upstream TLS certificate verification for this run. |
| `--timeout <secs>` | Per-request timeout in seconds (default `15`). |
| `--session-file <path>` | Load a JSON `SessionManager` (cookie jar, login macros, session rules, user identities). |
| `--compare-cookie <c>` | Replay authenticated endpoints with a secondary `Cookie` header for access-control comparison. |
| `--compare-auth <hdr>` | Replay authenticated endpoints with a secondary `Authorization` value. |
| `--compare-anonymous` | Replay authenticated endpoints with credentials stripped. |
| `--depth <n>` | Maximum crawl link depth (default `4`). |
| `--max-pages <n>` | Maximum crawled pages (default `1500`). |
| `--max-duration <secs>` | Stop after `<secs>` seconds and flush partial results cleanly. |
| `--project <path>` | Persist captured traffic and findings into this `.forge` project file. |
| `--report <path>` | Write findings report (`.sarif`, `.md`, `.json`, `.xml`, or HTML by default). |
| `--baseline <path>` | Diff against a prior JSON or SARIF report so only new findings are surfaced and gated. |
| `--fail-on-findings` | Exit `2` when one or more findings are reported. |
| `--fail-on <severity>` | Exit `2` for findings at or above `info`, `low`, `medium`, `high`, or `critical`. |
| `--min-confidence <c>` | Minimum confidence (`tentative`, `firm`, `certain`) for stdout, `--report`, and `--fail-on`. |
| `--json` | Emit findings as JSON on stdout instead of a summary table. |
| `--interactor <server>` | Interactsh relay URL (or comma-separated list) for out-of-band checks. |
| `--interactor-token <t>` | Authorization token for a private Interactsh relay. |
| `--oast-settle-ms <n>` | Delay in milliseconds before polling the relay after probes finish (default `2000`). |
| `--delay-ms <n>` | Minimum delay between requests in milliseconds (default `0`). |
| `--retries <n>` | Retries on transient network failure (default `2`). |
| `--no-backoff` | Disable automatic pause and retry on HTTP `429` or `503`. |
| `--from-openapi <path>` | Seed scan endpoints from an OpenAPI / Swagger file. |
| `--from-postman <path>` | Seed scan requests from a Postman Collection JSON file. |
| `--from-har <path>` | Seed scan requests from a HAR 1.2 archive. |
| `--from-graphql <path>` | Seed operations from a GraphQL introspection JSON file. |
| `--jwt-keys <path>` | Candidate HMAC secrets (one per line) for offline JWT signature checks. |
| `--browser-crawl` | Drive headless Chromium over CDP for client-rendered SPAs and DOM analysis. |
| `--browser-binary <p>` | Explicit Chromium/Chrome binary path for `--browser-crawl`. |
| `--browser-login <path>` | JSON array of CDP login steps (`navigate`, `fill`, `click`, `wait_for_selector`, `wait_ms`). |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

```bash
# Seed endpoints from OpenAPI, audit http://localhost:3000, and write SARIF
forgeproxy scan http://localhost:3000 \
  --from-openapi openapi.json \
  --intensity light \
  --report api-qa.sarif \
  --fail-on medium
```

---

## `intruder` {#cli-intruder}

Replay a raw HTTP request template across one or more input iteration sets substituted into `§...§` positions.

```bash
forgeproxy intruder --req <file> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]
forgeproxy intruder --attack-config <file.json> [options]
```

| Flag | Description |
| :--- | :--- |
| `--req <path>` | Raw HTTP request file with `§...§` markers (required unless `--attack-config` supplies the template). |
| `--wordlist <path>` | Stream one candidate per line from `<path>` (repeatable for `--pitchfork` / `--cluster-bomb`). |
| `--numbers <range>` | Lazy numeric sequence `FROM:TO[:STEP[:PAD]]` (for example `1:50` or `1:100:1:4`; repeatable). |
| `--charset <chars>` | Lazy character combinations of `--length` from `<chars>` (repeatable). |
| `--length <min[:max]>` | Character lengths for `--charset` (`1`–`16`, default `1`). |
| `--prefix <text>` | Prefix prepended to values generated by `--numbers` or `--charset`. |
| `--target <url>` | Target origin URL (defaults to the request's `Host` header). |
| `--attack-type <kind>` | Matrix mode: `sniper` (default), `battering-ram`, `pitchfork`, or `cluster-bomb`. |
| `--battering-ram` | Shorthand for `--attack-type battering-ram`. |
| `--pitchfork` | Shorthand for `--attack-type pitchfork` (pairs one input set per position). |
| `--cluster-bomb` | Shorthand for `--attack-type cluster-bomb` (Cartesian product across input sets). |
| `--threads <n>` | Concurrent in-flight worker threads (`1`–`50`, default `10`). |
| `--delay-ms <n>` | Minimum delay in milliseconds between requests across all threads. |
| `--retries <n>` | Retries on transient network error (default `2`). |
| `--no-backoff` | Disable automatic `429` / `503` backoff. |
| `--match-status <csv>` | Keep only matching status codes or classes (for example `200,4xx`). |
| `--hide-length <csv>` | Hide responses matching exact byte lengths. |
| `--grep <pattern>` | Flag responses containing a substring or `re:<regex>` (repeatable). |
| `--extract <name=re>` | Extract regex capture group `1` into a named output column (repeatable). |
| `--baseline` | Send one unmodified baseline request first and mark differing responses (`DIFF`). |
| `--only-diff` | Implies `--baseline`; output only rows that differ from the baseline response. |
| `--attack-config <path>` | Load a saved `AttackConfig` JSON file exported from the GUI. |
| `--raw-payloads` | Substitute values verbatim without position-aware encoding. |
| `--project <path>` | Stream exchanges and Intruder rows directly into this `.forge` database. |
| `--json` | Emit `{ "results": [...] }` JSON instead of tab-separated rows. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

```bash
# Test how GET /api/items?page=§1§ handles pages 1..20 against localhost:3000
forgeproxy intruder \
  --req page-check.http \
  --target http://localhost:3000 \
  --numbers 1:20 \
  --baseline --only-diff
```

---

## `repeat` {#cli-repeat}

Send a single raw HTTP request and print the response headers and body (or a JSON envelope).

```bash
forgeproxy repeat --req <file|-> [options]
```

| Flag | Description |
| :--- | :--- |
| `--req <path>` | Raw HTTP request file (binary-safe), or `-` to read from stdin (required). |
| `--target <url>` | Destination origin URL (defaults to `http://<Host>`). |
| `--identity <name>` | Replay using a named `UserIdentity` from `--project`. |
| `--proxy <url>` | Route through an upstream `http://` or `socks5://` proxy. |
| `--insecure` | Skip upstream TLS certificate verification. |
| `--timeout <secs>` | Per-request timeout in seconds (`1`–`300`, defaults to `settings.json`). |
| `--follow-redirects` | Follow `3xx` redirect responses. |
| `--http2` | Require HTTP/2 (`h2` ALPN over HTTPS). |
| `--http1` | Force HTTP/1.1 instead of automatic ALPN negotiation. |
| `--update-content-length` | Recompute `Content-Length` from body bytes instead of preserving an explicit header verbatim. |
| `--project <path>` | Apply project Match & Replace and Session rules, and record the exchange in `<path>`. |
| `--json` | Print a structured JSON envelope instead of the raw HTTP response. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

```bash
# Replay a modified request from stdin against http://localhost:3000
sed 's/?page=2/?page=3/' get-items.http | forgeproxy repeat --req - --target http://localhost:3000
```

---

## `proxy` {#cli-proxy}

Run the intercepting proxy headlessly and stream captured HTTP/HTTPS and WebSocket traffic into a `.forge` project file (snapshotting every 2 seconds and flushing cleanly on `Ctrl+C` / `SIGTERM` or `--duration`).

```bash
forgeproxy proxy --project <file.forge> [options]
```

| Flag | Description |
| :--- | :--- |
| `--project <path>` | Destination `.forge` project file (required). |
| `--bind <host>` | Listener bind address (defaults to `settings.json`, `127.0.0.1`). |
| `--port <n>` | Listener port (`1`–`65535`, defaults to `settings.json`, `8080`). |
| `--invisible` | Enable invisible/transparent proxy mode for non-proxy-aware clients. |
| `--redirect-host <host>` | With `--invisible`, forward all incoming connections to `<host>`. |
| `--redirect-port <n>` | With `--invisible`, forward all incoming connections to port `<n>`. |
| `--force-tls` | With `--invisible`, expect incoming TLS handshakes directly. |
| `--no-decrypt` | Tunnel HTTPS connections opaquely without MITM TLS decryption. |
| `--duration <secs>` | Stop automatically after `<secs>` seconds. |
| `--config <dir>` | Read `settings.json` and Root CA files from `<dir>`. |

```bash
# Record 60 seconds of local integration-test traffic on port 8080
forgeproxy proxy --project integration-qa.forge --port 8080 --duration 60
```

---

## `sequence` {#cli-sequence}

Collect tokens from a live endpoint or read a token file and evaluate statistical randomness.

```bash
forgeproxy sequence (--file <tokens> | (--url <url> | --req <file>) (--extract <what> | --cookie <name>) --count <n>) [options]
```

| Flag | Description |
| :--- | :--- |
| `--file <path>` | Analyze pre-collected tokens from `<path>` (one per line). |
| `--url <url>` | Collect tokens by sending repeated `GET` requests to `<url>`. |
| `--req <path>` | Collect tokens by replaying a raw HTTP request file (any method/headers/body). |
| `--target <url>` | Override target origin when using `--req`. |
| `--extract <what>` | Response header name, `cookie:<name>`, or regex with one capture group. |
| `--cookie <name>` | Extract the named `Set-Cookie` value from each response. |
| `--count <n>` | Number of tokens to collect (`1`–`20000`). |
| `--threads <n>` | Concurrent capture threads (`1`–`50`, defaults to `sequencer_threads`). |
| `--delay-ms <n>` | Minimum delay between requests across threads. |
| `--retries <n>` | Retries on transient network failure. |
| `--no-backoff` | Disable automatic `429` / `503` backoff. |
| `--project <path>` | Record captured exchanges into `<path>`. |
| `--json` | Emit randomness metrics as JSON instead of the text report. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## `decode` {#cli-decode}

Transform text or binary bytes through a comma-separated chain of codecs, hashes, HMACs, or `jwt-decode`.

```bash
forgeproxy decode <transforms> [options]
```

| Flag | Description |
| :--- | :--- |
| `--input <text>` | Input string (reads raw bytes from stdin when neither `--input` nor `--file` is passed). |
| `--file <path>` | Read raw input bytes from `<path>`. |
| `--key <text>` | Shared secret string for `hmac-<hash>` transforms. |
| `--key-hex <hex>` | Shared secret as even-length hexadecimal bytes for `hmac-<hash>` transforms. |
| `--json` | Emit `{ "transforms", "output", "output_base64" }` JSON envelope. |

See [Decoder & JWT Inspector](decoder.md) for the complete list of 17 codecs and 10 hash functions.

---

## `discover` {#cli-discover}

Enumerate routes and nested directories under a base URL with soft-404 baseline filtering.

```bash
forgeproxy discover <base-url> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]
```

| Flag | Description |
| :--- | :--- |
| `--wordlist <path>` | Stream candidate path segments (one per line) from `<path>`. |
| `--numbers <range>` | Numeric candidate range `FROM:TO[:STEP[:PAD]]`. |
| `--charset <chars>` | Character-set combinations of lengths `--length`. |
| `--length <min[:max]>` | Character lengths for `--charset` (default `1`). |
| `--prefix <text>` | Prefix prepended to each generated candidate. |
| `--ext <csv>` | Comma-separated suffixes appended to each candidate (for example `",.json,.yaml"`). |
| `--depth <n>` | Maximum recursive directory depth (`0`–`6`, default `2`). |
| `--max-requests <n>` | Maximum requests to send (`1`–`50000`, default `2000`). |
| `--threads <n>` | Concurrent worker threads (`1`–`32`, default `8`). |
| `--delay-ms <n>` | Minimum delay between requests across threads. |
| `--retries <n>` | Retries on transient network failure (default `2`). |
| `--no-backoff` | Disable automatic `429` / `503` backoff. |
| `--no-sitemap` | Do not seed extra path segments from `--project`'s Site Map. |
| `--ignore-scope` | Probe routes even when excluded by `--project`'s Target Scope. |
| `--header "Name: value"` | Attach an extra header to every discovery request (repeatable). |
| `--cookie <cookies>` | Attach cookies (`"a=1; b=2"`) to every discovery request. |
| `--proxy <url>` | Route traffic through an upstream `http://` or `socks5://` proxy. |
| `--insecure` | Skip upstream TLS certificate verification. |
| `--timeout <secs>` | Per-request timeout in seconds (`1`–`300`). |
| `--project <path>` | Reuse Site Map names, Scope, and Session rules from `<path>` and record discovered hits. |
| `--json` | Emit `{ "hits": [...] }` JSON instead of tab-separated lines. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

```bash
# Check documented and undocumented JSON routes under http://localhost:3000/api
forgeproxy discover http://localhost:3000/api --wordlist routes.txt --ext ",.json" --depth 2
```

---

## `tool` {#cli-tool}

List, run, import, or export registered external tools headlessly.

```bash
forgeproxy tool list [--config <dir>]
forgeproxy tool run <name> --target <url> [options]
forgeproxy tool import <file.json> [--config <dir>]
forgeproxy tool export [<name>] --out <file.json> [--config <dir>]
```

| Flag | Description |
| :--- | :--- |
| `--target <url>` | Target URL for `tool run` (required). |
| `--req <file>` | Raw HTTP request file for `{req_file}` and `Raw request` / `JSON envelope` stdin modes. |
| `--res <file>` | Raw HTTP response file for `{res_file}` and `Raw response` / `JSON envelope` stdin modes. |
| `--args <override>` | One-off argument template override for `tool run` (use `--args="..."` when starting with `--`). |
| `--proxy <url>` | Proxy URL for `{proxy}` and `Route via ForgeProxy` environment variables. |
| `--project <path>` | Merge parsed findings and persist the run record into `<path>`. |
| `--report <path>` | Write parsed findings to `.html`, `.md`, `.sarif`, `.json`, or `.xml`. |
| `--fail-on-findings` | Exit `2` when `tool run` finishes with one or more non-false-positive findings. |
| `--fail-on <severity>` | Exit `2` for non-false-positive findings at or above `info`, `low`, `medium`, `high`, or `critical`. |
| `--out <file.json>` | Destination JSON file for `tool export` (required). |
| `--config <dir>` | Read and write `settings.json` in `<dir>`. |

---

## `docs` {#cli-docs}

Extract the embedded offline manual to disk and open it in your default browser.

```bash
forgeproxy docs [PAGE] [options]
```

| Flag | Description |
| :--- | :--- |
| `PAGE` | Optional chapter slug (for example `index`, `search`, `repeater`, `cli`). Unknown slugs exit `2` and print valid slugs. |
| `--no-open` | Install the manual and print `Manual: <path>` without launching a browser. |
| `--dir <path>` | Install under `<path>/manual/<version>-<fingerprint>/` instead of the default data directory. |
| `-h`, `--help` | Print help text and exit. |
