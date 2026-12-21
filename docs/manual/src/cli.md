# CLI Reference

Every ForgeProxy subcommand runs headlessly without a display server and supports `--help`.

```text
forgeproxy [<subcommand>] [options] [<project.forge>]
```

Flags that take a value accept either `--flag value` or `--flag=value`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (everything asked for completed). |
| `1` | Invalid command line, I/O error, or an unfinished run. |
| `2` | `--fail-on-findings` / `--fail-on` triggered on reported issues, or `forgeproxy docs` was given an unknown page slug. |

## Top-Level Options (No Subcommand)

### Opening

- `<project.forge>` / `--project <path>`: Open or create this `.forge` project file.
- `--config <dir>`: Read and write `settings.json` and CA files in `<dir>` instead of the default config directory.
- `--bind <host>`: Override the proxy listener bind address.
- `--port <1-65535>`: Override the proxy listener port.
- `--target <url>`: Pre-fill the Automation tab's target bar on startup.

### Other Top-Level Flags

- `--tab <name>`: Open the GUI on the named tab.
- `--light`: Launch the GUI in the Light Workstation theme.
- `--screenshot <path>`: Render a few frames, save a PNG screenshot of the window, and exit.
- `-h`, `--help`: Print usage text and exit.
- `-V`, `--version`: Print version and exit.

---

## scan {#cli-scan}

Crawl and audit a URL or a single raw request for issues.

```bash
forgeproxy scan [<url>] [options]
```

| Flag | Description |
| --- | --- |
| `--req <path>` | Audit this raw HTTP request instead of a `GET` of `<url>`. |
| `--crawl` | Follow same-site links rather than auditing only the entry page. |
| `--profile <name>` | Apply a named scan profile (`Standard`, `Quick Passive`, `Thorough Audit`, or project profile). |
| `--intensity <level>` | Probe intensity: `passive`, `light`, `standard` (default), or `thorough`. |
| `--login-user <name>` | Username submitted to the first discovered login form. |
| `--login-password <pw>` | Password for form login (prefer `FORGEPROXY_LOGIN_PASSWORD` or `--login-password-file`). |
| `--login-password-file <p>` | Read the login password from a file (trailing newline trimmed). |
| `--login-url <url>` | Explicit login page URL to authenticate at before crawling. |
| `--login-in-indicator <s>` | Substring expected in the response after a successful login. |
| `--login-out-indicator <s>` | Substring indicating the session expired and needs re-login. |
| `--header "Name: value"` | Send an extra header with every request (repeatable). |
| `--cookie <cookies>` | Seed cookies (`"a=1; b=2"`) for the scan. |
| `--include <prefix>` | Add a scope include prefix rule (repeatable). |
| `--exclude <prefix>` | Add a scope exclude prefix rule (repeatable). |
| `--proxy <url>` | Route scan traffic through an `http://` or `socks5://` upstream proxy. |
| `--insecure` | Skip upstream TLS certificate verification for this run. |
| `--timeout <secs>` | Per-request timeout in seconds (default `15`). |
| `--session-file <path>` | Load a JSON `SessionManager` (cookie jar, login macros, session rules, identities). |
| `--compare-cookie <c>` | Replay authenticated endpoints with a secondary `Cookie` header. |
| `--compare-auth <hdr>` | Replay authenticated endpoints with a secondary `Authorization` value. |
| `--compare-anonymous` | Replay authenticated endpoints with credentials stripped. |
| `--depth <n>` | Maximum crawl depth (default `4`). |
| `--max-pages <n>` | Maximum crawled pages (default `1500`). |
| `--max-duration <secs>` | Stop the scan after this many seconds and flush partial results. |
| `--project <path>` | Save findings and captured traffic into a `.forge` file. |
| `--report <path>` | Write findings (`.sarif`, `.md`, `.json`, `.xml`, else HTML). |
| `--baseline <path>` | Compare against a prior JSON/SARIF report and gate only new findings. |
| `--fail-on-findings` | Exit `2` when one or more issues are reported. |
| `--fail-on <severity>` | Exit `2` only for issues of `info`, `low`, `medium`, `high`, or `critical` severity or worse. |
| `--min-confidence <c>` | Minimum confidence (`tentative`, `firm`, `certain`) for output, `--report`, and `--fail-on`. |
| `--json` | Print findings as JSON instead of a table. |
| `--interactor <server>` | Interactor relay URL for out-of-band checks. |
| `--interactor-token <t>` | Authorization token for the Interactor relay. |
| `--oast-settle-ms <n>` | Wait time in milliseconds before polling the relay (default `2000`). |
| `--delay-ms <n>` | Minimum delay between requests in milliseconds (default `0`). |
| `--retries <n>` | Retries after a network failure (default `2`). |
| `--no-backoff` | Disable automatic pause/retry on HTTP `429` or `503`. |
| `--from-openapi <path>` | Seed endpoints from OpenAPI/Swagger JSON. |
| `--from-postman <path>` | Seed requests from a Postman Collection JSON. |
| `--from-har <path>` | Seed requests from a HAR 1.2 archive. |
| `--from-graphql <path>` | Seed operations from a GraphQL introspection JSON schema. |
| `--jwt-keys <path>` | Candidate HMAC keys (one per line) for offline JWT key verification. |
| `--browser-crawl` | Drive headless Chromium over CDP for JS-rendered SPAs and DOM sinks. |
| `--browser-binary <p>` | Explicit Chromium/Chrome binary path for `--browser-crawl`. |
| `--browser-login <path>` | JSON file of browser login steps (`navigate`/`fill`/`click`/`wait`) replayed over CDP. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## intruder {#cli-intruder}

Replay a request with an input iteration set substituted into `§`-marked positions.

```bash
forgeproxy intruder --req <file> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]
```

| Flag | Description |
| --- | --- |
| `--req <path>` | Raw request file containing `§§` markers (required). |
| `--wordlist <path>` | Stream one value per line from `<path>`. |
| `--numbers <range>` | Numeric range `FROM:TO[:STEP[:PAD]]` (for example `1:500` or `0:1000:10:4`). |
| `--charset <chars>` | Character set for generated combinations of lengths `--length`. |
| `--length <min[:max]>` | Lengths to generate with `--charset` (default `1`). |
| `--prefix <text>` | Prefix prepended to each generated value with `--numbers` or `--charset`. |
| `--target <url>` | Destination URL (defaults to the request's `Host` header). |
| `--attack-type <kind>` | Attack mode: `sniper` (default), `battering-ram`, `pitchfork`, or `cluster-bomb`. |
| `--battering-ram` | Shortcut for `--attack-type battering-ram`: place the same value in every marked position at once. |
| `--pitchfork` | Shortcut for `--attack-type pitchfork`: pair multiple input sets side by side (one per position). |
| `--cluster-bomb` | Shortcut for `--attack-type cluster-bomb`: Cartesian product across multiple input sets. |
| `--threads <n>` | Concurrent in-flight requests (default `10`). |
| `--delay-ms <n>` | Minimum delay between requests across all threads. |
| `--retries <n>` | Retries after a network failure (default `2`). |
| `--no-backoff` | Disable automatic pause/retry on HTTP `429`/`503`. |
| `--match-status <csv>` | Keep only matching status codes or classes (for example `200,3xx`). |
| `--hide-length <csv>` | Drop results matching these response body lengths. |
| `--grep <pattern>` | Flag responses matching a substring or `re:<regex>` (repeatable). |
| `--extract <name=re>` | Extract capture group 1 into a named column (repeatable). |
| `--baseline` | Compare each response against an unmodified baseline request. |
| `--only-diff` | With `--baseline`, show only responses differing from the baseline. |
| `--attack-config <path>` | Load a saved JSON Intruder configuration. |
| `--raw-payloads` | Substitute values byte-for-byte without percent-encoding delimiter characters. |
| `--project <path>` | Persist captured exchanges into a `.forge` file. |
| `--json` | Print results as JSON instead of a table. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## repeat {#cli-repeat}

Send one raw HTTP request and print the response.

```bash
forgeproxy repeat --req <file> [options]
```

| Flag | Description |
| --- | --- |
| `--req <path>` | Raw request file to send (use `-` to read from stdin; required). |
| `--target <url>` | Destination URL (defaults to `Host` header over plain HTTP). |
| `--identity <name>` | Apply a named session identity from `--project`. |
| `--proxy <url>` | Route this request through an upstream proxy (`http://` or `socks5://`). |
| `--insecure` | Skip upstream TLS certificate verification for this run. |
| `--timeout <secs>` | Per-request timeout in seconds (defaults to `settings.json`). |
| `--follow-redirects` | Follow `3xx` redirects. |
| `--http2` | Require HTTP/2 (`h2` ALPN over HTTPS). |
| `--http1` | Force HTTP/1.1 instead of automatic HTTP/2 ALPN negotiation. |
| `--update-content-length` | Recompute `Content-Length` from body size instead of keeping the file's explicit header verbatim. |
| `--project <path>` | Apply the project's scoped Match & Replace and session rules and stream the exchange into it. |
| `--json` | Print a JSON envelope instead of the raw response. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## proxy {#cli-proxy}

Run the intercepting proxy headlessly and write captured traffic to a `.forge` project.

```bash
forgeproxy proxy --project <file> [options]
```

| Flag | Description |
| --- | --- |
| `--project <path>` | Destination `.forge` project file (required). |
| `--bind <host>` | Listener bind address (defaults to `settings.json`). |
| `--port <n>` | Listener port (defaults to `settings.json`). |
| `--invisible` | Enable invisible/transparent proxy mode (for DNS/hosts redirects). |
| `--redirect-host <host>` | With `--invisible`, forward all traffic to `<host>`. |
| `--redirect-port <n>` | With `--invisible`, forward all traffic to port `<n>`. |
| `--force-tls` | With `--invisible`, assume TLS on incoming connections. |
| `--no-decrypt` | Tunnel HTTPS connections opaque without TLS interception. |
| `--duration <secs>` | Stop automatically after `<secs>` seconds (otherwise runs until Ctrl+C / SIGTERM). |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## sequence {#cli-sequence}

Measure the statistical randomness of a sample of tokens.

```bash
forgeproxy sequence (--file <tokens> | (--url <url> | --req <file>) (--extract <what> | --cookie <name>) --count <n>) [options]
```

| Flag | Description |
| --- | --- |
| `--file <path>` | Read tokens from `<path>`, one per line. |
| `--url <url>` | Collect tokens by requesting `<url>` repeatedly. |
| `--req <path>` | Collect tokens by replaying this raw HTTP request repeatedly (supports any method/body). |
| `--target <url>` | With `--req`, override the destination origin (defaults to the `Host` header). |
| `--extract <what>` | Header name, `cookie:<name>`, or regex with one capture group to extract each token. |
| `--cookie <name>` | Extract the named `Set-Cookie` value from each response. |
| `--count <n>` | Number of tokens to collect. |
| `--threads <n>` | Concurrent capture workers (defaults to `settings.json`). |
| `--delay-ms <n>` | Minimum delay between requests across all threads. |
| `--retries <n>` | Retries after a network failure (defaults to `settings.json`). |
| `--no-backoff` | Disable automatic pause/retry on HTTP `429`/`503`. |
| `--project <path>` | Stream captured exchanges into a `.forge` project file. |
| `--json` | Print the analysis as JSON. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## decode {#cli-decode}

Run text or binary data through a comma-separated chain of transforms, left to right.

```bash
forgeproxy decode <transforms> [options]
```

Transforms include `<codec>-encode` / `<codec>-decode` (`url`, `html`, `base64`, `base64url`, `base32`, `ascii-hex`, `hex`, `octal`, `binary`, `unicode`, `js`, `css`, `quoted-printable`, `gzip`, `deflate`, `zlib`, `brotli`), hashes (`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`), HMAC (`hmac-<hash>`), and `jwt-decode`.

| Flag | Description |
| --- | --- |
| `--input <text>` | Input text (reads stdin when neither `--input` nor `--file` is given). |
| `--file <path>` | Read raw input bytes from `<path>`. |
| `--key <text>` | Secret key for `hmac-<hash>` transforms. |
| `--key-hex <hex>` | Secret key as even-length hexadecimal bytes for `hmac-<hash>`. |
| `--json` | Wrap output in a JSON envelope. |

---

## discover {#cli-discover}

Enumerate routes and directories under a base URL with recursion and soft-404 baseline filtering.

```bash
forgeproxy discover <base-url> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]
```

| Flag | Description |
| --- | --- |
| `--wordlist <path>` | One candidate segment per line, streamed from disk. |
| `--numbers <range>` | Numeric range `FROM:TO[:STEP[:PAD]]`. |
| `--charset <chars>` | Character-set combinations of lengths `--length`. |
| `--length <min[:max]>` | Lengths to generate with `--charset` (default `1`). |
| `--prefix <text>` | Prefix prepended to every candidate. |
| `--ext <csv>` | Comma-separated suffixes to try (for example `.json,.txt`). |
| `--depth <n>` | Maximum directory recursion depth (default `2`). |
| `--max-requests <n>` | Maximum requests to send (default `2000`). |
| `--threads <n>` | Concurrent worker threads (default `8`). |
| `--delay-ms <n>` | Minimum delay between requests across threads. |
| `--retries <n>` | Retries after a network failure (default `2`). |
| `--no-backoff` | Disable automatic `429`/`503` pause backoff. |
| `--no-sitemap` | Do not seed extra candidate names from the project's Site Map. |
| `--ignore-scope` | Probe routes even when they fall outside the project's Target Scope. |
| `--header "Name: value"` | Send this header with every request (repeatable). |
| `--cookie <cookies>` | Send these cookies with every request (`"a=1; b=2"`). |
| `--proxy <url>` | Route discovery traffic through an upstream proxy (`http://` or `socks5://`). |
| `--insecure` | Skip upstream TLS certificate verification for this run. |
| `--timeout <secs>` | Per-request timeout in seconds (defaults to `settings.json`). |
| `--project <path>` | Use site-map names, scope, and session rules from this `.forge` file and stream exchanges into it. |
| `--json` | Print discovered routes as JSON. |
| `--config <dir>` | Read `settings.json` from `<dir>`. |

---

## tool {#cli-tool}

List, run, import, or export registered external tools headlessly.

```bash
forgeproxy tool list [--config <dir>]
forgeproxy tool run <name> --target <url> [options]
forgeproxy tool import <file.json> [--config <dir>]
forgeproxy tool export [<name>] --out <file.json> [--config <dir>]
```

| Flag | Description |
| --- | --- |
| `--target <url>` | Target URL for `tool run` (required). |
| `--req <file>` | Raw HTTP request file for `{req_file}` and request stdin modes. |
| `--res <file>` | Raw HTTP response file for `{res_file}` and response stdin modes. |
| `--args <override>` | One-off argument template override for `tool run` (does not modify `settings.json`). |
| `--proxy <url>` | Proxy URL for `{proxy}` and `route_via_proxy` environment variables. |
| `--project <path>` | Save consolidated findings and the completed run record into this `.forge` project. |
| `--report <path>` | Write findings to `<path>` (`.html`, `.md`, `.sarif`, `.json`, or `.xml`). |
| `--fail-on-findings` | Exit `2` when `tool run` finishes having reported one or more non-false-positive findings. |
| `--fail-on <severity>` | Exit `2` only for non-false-positive findings of this severity or worse (`info`, `low`, `medium`, `high`, `critical`). |
| `--out <file.json>` | Destination JSON file path for `tool export` (required). |
| `--config <dir>` | Read and write `settings.json` in `<dir>` instead of the default config directory. |

---

## docs {#cli-docs}

Install the bundled offline manual locally and open it in the default web browser.

```bash
forgeproxy docs [PAGE] [options]
```

| Flag | Description |
| --- | --- |
| `--no-open` | Install the manual and print `Manual: <path>` without launching a browser. |
| `--dir <path>` | Install the manual under `<path>` instead of the default application data directory. |
| `-h`, `--help` | Print help text and exit. |

If launching a browser fails (for example over SSH), `forgeproxy docs` prints a warning to stderr while still printing `Manual: <path>` and exiting `0`. Passing an unknown `PAGE` slug exits `2` and lists all valid page slugs.
