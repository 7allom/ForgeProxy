<div align="center">
  <img src="assets/logo.png" width="128" alt="ForgeProxy logo" />
  <h1>ForgeProxy</h1>
  <p>A fast, lightweight HTTP/HTTPS intercepting proxy and web testing workbench, built with Rust &amp; egui.</p>
  <p>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/language-Rust-orange.svg" alt="Rust" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
    <a href="https://github.com/7allom/ForgeProxy/releases"><img src="https://img.shields.io/github/v/release/7allom/ForgeProxy?label=release" alt="Latest release" /></a>
  </p>
</div>

ForgeProxy sits between your browser and the applications you're testing. It records every request, lets you hold and edit traffic in flight, decrypts HTTPS with certificates it issues on the fly, and gives you a set of manual and automated testing tools around that traffic, all in one native desktop window.

The same single binary also runs without a window, so you can capture traffic, scan a target or replay a request from a terminal or a CI job.

> [!WARNING]
> **Use responsibly.** Only test systems you own or have explicit permission to test.

---

## Highlights

- **HTTPS with little or no setup.** The built-in **Open browser** button launches an installed browser in an isolated profile that already uses the proxy. Where the browser accepts it, ForgeProxy's root CA is trusted through a certificate pin given on the command line, so nothing is added to your operating system's or your everyday browser's certificate stores and certificate errors are never switched off wholesale. A browser that can't take the pin still gets the proxy, and you import the CA into that profile yourself.
- **Lightweight and native.** One executable, no runtime to install, a small memory footprint, and a native GUI on Linux and Windows.
- **A full toolkit around your traffic.** Intercept, HTTP history, a site map and scope, a scanner, Repeater, Intruder, Interactor, Sequencer, Decoder, Comparer, Logger, Organizer and Automation, all sharing the same history and scope.
- **Scriptable.** Headless `proxy`, `scan`, `repeat`, `intruder`, `discover`, `sequence` and `decode` subcommands, most with JSON output, and CI-friendly exit codes.

---

## Installation

### Pre-built binaries

Download the asset for your platform from [GitHub Releases](https://github.com/7allom/ForgeProxy/releases):

| Platform | Architecture | Release asset |
| --- | --- | --- |
| Linux | `x86_64` | `forgeproxy-linux-x86_64.tar.gz` |
| Windows | `x86_64` | `forgeproxy-windows-x86_64.zip` |

On Linux:

```bash
tar -xzf forgeproxy-linux-x86_64.tar.gz
./forgeproxy
```

On Windows, extract the zip and run `forgeproxy.exe`.

### Building from source

You need a stable Rust toolchain with `cargo` ([rustup.rs](https://rustup.rs)). On Debian or Ubuntu, also install the windowing and keyboard libraries (Windows needs nothing extra):

```bash
sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev
```

Then:

```bash
git clone git@github.com:7allom/ForgeProxy.git
cd ForgeProxy

# build and start ForgeProxy in one step
cargo run --release

# or just build: target/release/forgeproxy (forgeproxy.exe on Windows)
cargo build --release

# run the test suite
cargo test
```

Release builds are fully optimized, link-time optimized and stripped.

---

## Quickstart

### 1. Launch the app

Run `forgeproxy`. On start-up it:

- opens a temporary project (click the project name on the top bar and choose **Save project as...** to keep your work; you're asked before a temporary project with data in it is closed),
- starts the proxy listener on **`127.0.0.1:8080`** (change it under **Settings > Tools > Proxy > Proxy listeners**),
- loads its root CA from the config directory, or creates one on first run. The **Event log** in the status bar shows the result and the certificate's fingerprint.

### 2. Open the isolated browser

Click the globe on the top bar (or **Open browser** on the Dashboard or in Proxy > Intercept). ForgeProxy starts an installed browser in its own profile, with the proxy at `127.0.0.1:8080` already set and, if the browser supports it, the root CA pinned. Your everyday browser profile is never touched. If the browser it finds can't take the pin, the Event log says so and you import the exported certificate into that profile.

> [!TIP]
> To use a different browser, phone, or tool, point its HTTP and HTTPS proxy at `127.0.0.1:8080`. To intercept its HTTPS, visit `http://forgeproxy/` (through the proxy) or `http://<proxy-host>:<port>/` directly to download the root certificate (DER or PEM), or export it from **Settings > Tools > Proxy** and import it into that client's trusted authorities.

### 3. Intercept HTTPS against your target

1. **HTTPS interception is on by default.** **Intercept HTTPS**, in the Root CA certificate section of **Settings > Tools > Proxy**, is ticked out of the box. Untick it to pass HTTPS through unopened. If you change it while a launched browser is open, close the browser and launch it again: a running instance keeps the settings it started with.
2. **Define the scope.** In **Target > Scope**, add include rules such as `https://shop.example.com` or `*.example.com`. Use **Check a URL** to try them out.
3. **Intercept only what matters.** In **Proxy > Intercept**, tick **Only in scope** and turn **Intercept on**. Requests to your target are held for you to edit, forward or drop, and everything else goes straight through (and is still recorded).
4. **Review the traffic.** Decrypted requests appear in **Proxy > HTTP history** with full `https://` URLs, status codes and bodies. Right-click any row to send it to another tool or to add it to scope.

If a client refuses the intercepted connection because it pins its server certificate, add its host (`api.example.com`, or `*.example.com` for subdomains) under **Settings > Tools > Proxy > TLS pass-through**, and its HTTPS is tunnelled unopened.

---

## Features

### Proxy

- **Intercept**: hold outgoing HTTP requests, incoming HTTP responses (skipping media MIME types by default, or on demand via **Forward & intercept response**), and WebSocket messages in either direction, edit them, then forward or drop them (including **Forward all** and **Drop all** when multiple items wait). **Only in scope** holds just your target's traffic.
- **HTTP history**: everything that went through the proxy, with a **Proto** column (`H2` / `H1.1`) showing the negotiated protocol and a GraphQL request's operation (`mutation SignIn`) in a column of its own, since every operation against an endpoint is otherwise the same method on the same path. Annotate any row in HTTP history, Logger, or the site map with a highlight colour, comment, and tags (persisted in the project database and exported in CSV notes). Search it with plain text or a regex, show only certain status classes (2xx to 5xx), filter to highlighted or annotated rows, hide static files and requests that got no response, or limit it to your scope. For anything more, type a filter expression: `method == POST and status >= 400`, `protocol == HTTP/2`, `highlight == red or tag == idor`, `host contains api and not path ends .js`, `resp.header("Set-Cookie") and not resp.header("Set-Cookie") contains secure`. Fields cover the table's columns, annotations (`highlight`, `comment`/`note`, `tag`) and the messages themselves (`req`, `resp`, `req.body`, `resp.body`, `req.header("Name")`), which are read from disk in the background. The site map's request list takes an expression too. Right-click a row to highlight it, send it to Repeater, Intruder, Sequencer, Decoder, Comparer or Organizer, add it to or remove it from scope, or copy it as a command line.
- **Listeners & networking**: negotiate **HTTP/2** (`h2` over TLS ALPN, with pure-Rust RFC 9113 framing and RFC 7541 HPACK) on both the browser and upstream proxy legs (toggleable under **Settings > Network > TLS / Protocols**), run multiple proxy listeners on separate interfaces/ports, enable **invisible / transparent mode** (routing origin-form HTTP by `Host` header and direct TLS connections by SNI, or to a fixed redirect target) for non-proxy-aware clients, and serve the built-in CA download page at `http://forgeproxy/`. Configure authenticated HTTP CONNECT / SOCKS5 upstream proxies with per-host routing rules, per-host platform authentication (Basic, Bearer, Digest MD5/SHA-256, and NTLMv2), and per-host PEM client TLS certificates (mTLS) under **Settings > Network**.
- **WebSockets**: connections the proxy has upgraded, and the messages that went over them. Each row says which way it went, what kind of frame carried it, how long it was and what it said; payloads are decompressed for reading when the handshake agreed to compress them, and shown as hex when they are not text. What goes on the wire is never changed: frames are forwarded exactly as they arrived, mask and all, and only a copy is decoded. The composer at the foot of the tab sends a message of your own, as text or as hex bytes, on a connection that is still open.
- **GraphQL**: a request carrying an operation is recognised wherever it arrives — a JSON body, an `application/graphql` document, a query string, a batch of several, or a message over a WebSocket — and the operation it carries (`mutation SignIn`) is shown, searched and sorted as a column of its own. Any message pane will show it as **GraphQL**: the document re-indented, with its variables as JSON under it, instead of one long escaped string.
- **Match and replace**: rules that rewrite the request line, request or response headers, or request or response bodies, with plain text or regular expressions. Each rule can be restricted to **In scope only** or a specific **Host filter** (`api.example.com`, `*.example.com`). They apply to proxied traffic and to requests sent from Repeater. In a header rule, an empty match adds the replacement as a new header and an empty replacement removes the matching headers.
- **External command rules**: a rule can pipe the matched headers or body through one of your registered programs (Settings > External tools) and use its output instead, for jobs like re-signing a request or decoding a custom format. A rule stores only the program's name, so a project file never carries a command line: open someone else's project and its command rules do nothing until you register a program of that name yourself (the Event log tells you which). Each run has a time limit (1 second by default, set per rule) and a 4 MiB output cap. If the program fails, times out or exits non-zero, the original traffic goes through unchanged and a warning goes to the Event log.
- **Clean bodies**: chunked responses are decoded into plain bodies with an exact `Content-Length` before they reach history, your rules or the browser. Responses to requests ForgeProxy sends itself (Repeater, Intruder, the scanner, the CLI) are unpacked from gzip or deflate.

### Target

- **Site map**: a hierarchical tree of every host and path in history (grouped by origin and path segment), with issue severity count badges per branch, per-branch **Insights** (discovered query/form/JSON/cookie parameters, issues, analyst comments/tags, scripts, and statically extracted JS-referenced endpoints), **Import API / HAR…** (OpenAPI/Swagger JSON, Postman Collection v2, HAR 1.2 archives, and GraphQL introspection schemas seeded straight into the site map and scanner), **Scan this branch**, **Discover content under branch…**, filter expressions, and **Search all traffic** across request and response headers and bodies.
- **Scope**: include and exclude rules. A simple rule is a URL prefix, an origin, a host name, or a domain with its subdomains (`*.example.com`). An advanced rule matches protocol, host, port and path separately, with regular expressions. Scope decides what **Only in scope** holds in Intercept and what the history and site map show when you filter to it.
- **Discovery**: recursive route and file inventory under any base URL, driven by user-loaded input iteration sets (list, number range, character set, combinations, or streamed wordlist file) plus segment names already observed in the site map, with per-directory soft-404 baseline filtering and shared resource-pool pacing. Also available headless via `forgeproxy discover`.

### Scanner

Start a scan from **Dashboard > New scan**, or with `forgeproxy scan` on the command line. The scanner fetches the URL you give it, optionally crawls links, `robots.txt`, `sitemap.xml`, `srcset`, `Location` redirects and statically referenced JS endpoints (plus optional headless Chromium **CDP browser crawling** for JS-rendered SPAs, XHR/fetch capture, recorded browser login playback, bidirectional cookie sync, and runtime DOM inspection), fills in and submits the forms it finds, seeds endpoints from imported OpenAPI/Postman/HAR/GraphQL specifications, and audits everything it reaches. Each finding carries its CWE number, CVSS 3.1 base score/vector, OWASP Top 10 (2021) category, OWASP ASVS reference, and root-cause remediation group.

- **Passive checks** read each response and send no traffic of their own: missing HSTS, CSP (including directive quality analysis and `Report-Only` detection), `Permissions-Policy`, cross-origin isolation (`COOP`/`COEP`/`CORP`), clickjacking, `X-Content-Type-Options` and `Referrer-Policy` protection; permissive or duplicate cross-origin sharing headers; cookies without `Secure`, `HttpOnly` or `SameSite`, invalid `__Host-`/`__Secure-` prefixes and broad `Domain=` scoping; mixed content, missing subresource integrity, active content pulled from other origins and outdated client-side libraries (extensible via `<config_dir>/forgeproxy/client_libs.json`); cacheable sensitive responses; passwords sent over plain HTTP or with autocomplete on; directory listings; sensitive tokens carried in the URL; unsigned or unprotected web tokens; exposed source maps, stack traces, version banners and credentials in responses; and client-side source-to-sink and message-handler patterns. You can also run these over traffic you have already browsed, with **Audit captured traffic** from the command palette.
- **Active checks** probe each insertion point — query and form parameters, JSON values, GraphQL variables, XML elements and attributes, multipart fields and filenames, cookies, nested encoded values (Base64/JSON/double-URL), URL path segments and filenames, parameter names, whole bodies, user-marked `§...§` spans, and selected request headers — using double-baseline similarity and confirmation before reporting: reflected cross-site scripting, SQL, template, XPath and LDAP injection, path traversal, CR/LF response splitting, open redirection, host-header injection, active CORS origin reflection, HTTP method-override/verb handling, prototype pollution, exposed VCS/configuration and backup files, GraphQL checks (introspection, batching, field suggestions, alias amplification, and GET/form CSRF), active JWT checks (signature verification enforcement and offline weak HMAC key testing with user-supplied candidate keys), TLS certificate and legacy protocol inspection, and active WebSocket `Origin` enforcement verification. Missing anti-CSRF tokens, a session identifier that is not rotated at login, and cookie-authenticated upgraded (WebSocket) connections are reported too.
- **Out-of-band checks**, when an Interactor relay is set up: plants canaries across every audited request's insertion points (including XML endpoints) and correlates each callback back to the exact point that caused it.
- **Sessions, login macros, and multi-identity access-control checks** (**Settings > Network > Connections**): maintain a project-scoped **Cookie jar** (domain/path/scheme-aware) shared across the Scanner, Repeater, and Intruder; record multi-step **Login macros** with response extractors (body regex, response header, and RFC 6901 JSON pointer) feeding `{{var}}` placeholders into subsequent steps and injected headers; define **Session rules** that detect expired sessions (by status code, `Location` redirect substring, or response body substring), re-run the login macro automatically, and retry the request once; and configure secondary or anonymous **User identities** (static headers or isolated macro sessions) so the scanner replays authenticated endpoints and compares responses to report horizontal/vertical access-control bypasses (CWE-639) and missing authorization (CWE-862).

**Scan profiles, intensity and triage** — manage named **Scan profiles** (intensity, crawl limits, request delay, and per-check enable/disable toggles) under **Settings > Tools > Scanner** and pick a profile in **New scan**. Running scans can be **Paused / Resumed** or **Stopped** cleanly from the Dashboard. Each finding supports triage **status** (`New`, `Confirmed`, `False positive`, `Accepted risk`, `Resolved`), **severity override**, analyst **notes**, and highlighted request/response **evidence** — all preserved across re-scans. The crawl and every probe stay inside the project's **scope** when one is set, and fall back to same-origin otherwise. Give the crawler a username and password under **Settings > Scanner** (kept with the project) and it submits them to the first login form it meets, then audits the pages behind the login and checks that the session identifier was rotated.

To audit one request exactly as the application receives it (a POST form, a JSON/XML/multipart API call, with its cookies, tokens, or `§...§` custom markers), right-click it in HTTP history, the site map, Repeater or any message and choose **Scan this request**. It is audited without crawling, using the active scan profile. On the command line: `forgeproxy scan --req request.txt [<url>]`.

The scanner and Intruder send through one resource pool. You set the least time between requests (Intruder also sets how many are in flight). A request that gets no response is tried again, after waits that double: 0.5 s, then 1 s, 2 s. When the target answers 429 or 503, every request pauses for the `Retry-After` it gave, and the scan's log says so. Timing-based checks measure the exchange itself, so a pause never looks like a slow response. These settings are under Settings > Scanner and Intruder, and on the command line as `--delay-ms`, `--retries` and `--no-backoff`.

Findings show up in the scan's task on the Dashboard and in **All issues**, and export as **printable HTML** (with executive summary and print CSS), **Markdown**, **SARIF 2.1.0** (for GitHub Code Scanning and CI), **XML**, or **JSON** reports — filterable by minimum severity, minimum confidence, triage status, and false-positive inclusion — carrying CWE background, CVSS 3.1, OWASP Top 10, ASVS, evidence highlight offsets (`<mark>` in HTML), and a remediation summary grouped by root cause. In CI, `forgeproxy scan` supports `--profile <name>`, `--baseline <report.sarif|json>` (fail only on newly introduced issues), `--min-confidence`, `--include`/`--exclude`, `--proxy`, `--insecure`, `--timeout`, and `--login-password-file`. **Target > Issues** lists every weakness the scanner knows about.

The Dashboard also has a **live passive crawl** task. While its **Capturing** switch is on, it lists the items your proxied browsing adds to the site map; use **Audit captured traffic** to run the passive checks over them.

### Manual testing tools

| Tool | What it does |
| --- | --- |
| **Repeater** | Edit and resend HTTP requests in named tabs with an **Auto / HTTP/1.1 / HTTP/2** protocol selector (and `forgeproxy repeat --http2` on the CLI), per-tab send history (Back/Forward and history jump), in-flight request cancel, tab groups with **Send group** (sequential for stateful flows or barrier-synchronized parallel for race-condition testing), and standalone **WebSocket Replay** (`ws://` / `wss://` client with custom handshake headers, live message log, and a WebSocket Iterator over `§...§` positions). |
| **Intruder** | Mark positions with `§...§` and run Sniper, Battering ram, Pitchfork or Cluster bomb across **N input sets** with per-set **processing rules** (prefix/suffix, URL/Base64/HTML/hex encode/decode, case, MD5/SHA-1/SHA-256 hash, regex replace), **save/load JSON attack configs**, per-attack **grep-match** rules, **regex extract columns**, response timing, and **baseline response diffing** with full result filtering and sorting. Each input set is a list, number range, character-set generator, slot combinations, or a streamed wordlist file evaluated lazily by index. The CLI `intruder` supports `--wordlist`, `--numbers`, `--charset`, `--grep`, `--extract`, `--baseline`, `--only-diff` and `--attack-config`. |
| **Interactor** | Generate unique callback addresses against public or self-hosted `interactsh-server` relays (with comma-separated failover lists, automatic `Bearer`/raw-token auth negotiation, extra-interaction parsing, clean `/deregister`, and a built-in **Self-host guide**), plant them in requests, and watch for DNS, HTTP, SMTP, LDAP, SMB and other callbacks. |
| **Sequencer** | Collect session tokens live or paste them in, then measure their randomness with character-level and bit-level FIPS statistical tests, consecutive-sample sequence and transition-correlation detection, Deflate compression ratio, and an effective-entropy estimate. |
| **Decoder** | Chain URL, HTML, Base64, Base64URL, Base32, hex, octal, binary, Unicode/JavaScript/CSS escapes, quoted-printable, GZIP, raw deflate, zlib and Brotli encode and decode steps, compute MD5/SHA-1/SHA-2/SHA-3 hashes and HMACs, try smart decode, or split a JWT into its header and payload. |
| **Message panes** | Every request, response and WebSocket payload reads as **Raw**, **Pretty** (JSON and markup re-indented and coloured), **Hex** (16 bytes a row with an ASCII column) or **GraphQL**. Each pane remembers its own choice; Settings > Display sets which one they open on. **Find in message** (Ctrl+Shift+F, Cmd+Shift+F on macOS, or the right-click menu) marks every match and steps through them. In an editable message (Repeater, Intercept, Intruder, Sequencer), right-click a selection to URL-, Base64- or HTML-encode or decode it in place. |
| **Comparer** | Word-level and byte-level diffs of two messages in side-by-side panes that stay level, with an **Ignore dynamic** toggle that normalizes timestamps, UUIDs, nonces, JWTs, and volatile HTTP headers before diffing. |
| **Logger** | Every request sent by Proxy, Repeater, Intruder, the scanner and Sequencer, with its response. |
| **Organizer** | Keep interesting requests in collections, each with a status (new, in progress, postponed, done, ignored) and your notes. |
| **Inspector** | A side panel (`Ctrl+Shift+N`) that breaks the selected message into parameters, headers and cookies, and a GraphQL request into its operation and each of its variables. |

### Automation

- **External tools & pipelines**: Register your own programs and chain them into pipelines. Arguments are templates: `{url}`, `{host}`, `{path}`, `{req_file}`, `{res_file}` and the like are filled in from the selected request, `{prev_out_file}` holds the previous step's output, and `{var:KEY}` takes a value you give when starting the run. Nothing goes through a shell, so a URL containing `;` or `$(...)` reaches the program as plain text. Output streams into a live console, and a program can be set to have the findings it prints as JSON imported into the issue list. Pipelines export as bundle files you can share, and run unattended from the command line.
- **Embedded scripting (Rhai)** (**Automation > Scripts**): Author sandboxed Rhai scripts that plug into five extension points — **Traffic hooks** (`on_request` / `on_response` across HTTP/1.1 and HTTP/2 proxy traffic), **Passive checks** (`check_passive` during scans and history passive audits), **Active checks** (`check_active` with scope-gated `send_request`), **Traffic filters** (`matches` in HTTP History and Logger), and **Input generators** (`item_at` / `generate` evaluated lazily by index in Intruder, Content Discovery, and WebSocket Iterator). Scripts run strictly in-memory with hard resource caps (50,000 operations, call/expression depth limits, no filesystem/environment/process access) and explicit per-script least-privilege permissions (`Read traffic`, `Modify traffic`, `Report findings`, `Send network requests`), with built-in starter templates, `.rhai` import/export, and an in-editor **Compile & Test** dry-run console.

### Projects

A project is a `.forge` file: a SQLite database holding the history (which the site map is built from), captured WebSocket messages, scope, Match and replace rules, session handling state (cookie jar, login macros, session rules, user identities, and extracted variables), Dashboard tasks and their findings, Repeater tabs, the Intruder setup, Interactor payloads and interactions, Organizer items, and the project's proxy settings.

- **Traffic lives on disk.** Each request and response is written to the project file as it is recorded, byte for byte (uploads, images and protobuf bodies included). Memory holds only the table's columns; a message is read from disk when you open it, so a long engagement doesn't grow the app's memory with it.
- **Autosave.** The rest of the project is saved every 30 seconds when it has changed, when you switch projects and when you quit. A temporary project keeps its traffic in a database in the data folder below, deleted when the project is closed; **Save project as** moves it into the file you choose.
- **Older projects** (one JSON document, as earlier versions wrote them) are converted to the new format in place the first time you open them. Nothing is lost, but no copy of the old file is kept: keep one yourself if an older version still needs to open it.

---

## Getting around

- **Top bar**: the project menu (click the project name), a search box that finds any tool or action (`Ctrl+K`), the browser and settings buttons, and a `⋯` menu for the theme, the Inspector, keyboard shortcuts and exit.
- **Left rail**: the Dashboard, then the tools in three groups: Traffic (Proxy, Target, Logger), Testing (Repeater, Intruder, Interactor, Sequencer) and Tools (Decoder, Comparer, Organizer, Automation). On a narrower window it shrinks to icons, and on a very narrow one it becomes a slide-out menu.
- **Status bar**: the Event log, All issues, and the listener's state at a glance.
- **Shortcuts**: every tool has one, and you can change them under **Settings > Hotkeys**.
- **Themes**: dark by default, with a light theme in the `⋯` menu (or start with `--light`).

---

## Command line

Each subcommand has its own `--help`. Exit codes are `0` for success, `1` for a bad command line or a run that didn't finish, and `2` when `--fail-on-findings` is set and something was found.

```bash
# record traffic with no window, until Ctrl+C or for ten minutes
forgeproxy proxy --project capture.forge --port 8080
forgeproxy proxy --project capture.forge --duration 600

# crawl and scan a site, write a report, and fail the CI job on any finding
forgeproxy scan https://staging.example.com --crawl --report issues.html --fail-on-findings

# a thorough scan behind a login, written as a JSON report (carrying CWE text and remediation)
forgeproxy scan https://staging.example.com --crawl --intensity thorough \
  --login-user tester --login-password 's3cret!' --report issues.json

# an API scan carrying a token, failing CI only on medium or worse
forgeproxy scan https://api.staging.example.com --crawl --header "Authorization: Bearer $TOKEN" \
  --fail-on medium --report issues.json

# session refresh via a session JSON file plus multi-identity access-control comparison
forgeproxy scan https://staging.example.com/dashboard --crawl \
  --session-file session.json --compare-cookie "sid=$USER_B" --compare-anonymous --json

# out-of-band (blind) checks through an Interactor relay
forgeproxy scan https://staging.example.com --crawl --interactor relay.example.com

# seed a scan from an OpenAPI/Postman/HAR/GraphQL spec and check JWT HMAC keys
forgeproxy scan https://api.staging.example.com --from-openapi openapi.json --jwt-keys keys.txt --json

# crawl a JS-rendered SPA with headless Chromium over CDP (with optional recorded login steps)
forgeproxy scan https://spa.staging.example.com --crawl --browser-crawl --browser-login login-steps.json --report issues.html

# send a raw request saved in a file
forgeproxy repeat --req login.txt --target https://staging.example.com --follow-redirects

# run an input set through a request with baseline diffing, grep match and regex extract
forgeproxy intruder --req search.txt --wordlist terms.txt --baseline --grep "welcome" --extract "id=id=(\d+)" --match-status 200,3xx

# enumerate routes under a base URL with recursion and soft-404 filtering
forgeproxy discover https://staging.example.com/api --wordlist routes.txt --ext ",.json" --depth 2 --json

# token randomness and decoding
forgeproxy sequence --file tokens.txt
forgeproxy decode url-decode,base64-decode,jwt-decode --input "..."

# run a saved Automation pipeline unattended
forgeproxy --run-plan nightly --target https://staging.example.com --report out.html
```

`--json` works on most subcommands, `scan` takes `--header` (repeatable) and `--cookie` for every request and reads `FORGEPROXY_LOGIN_PASSWORD` when `--login-password` is not given, `--project` keeps the results in a `.forge` file, and `--config <dir>` points at a different settings folder, which is handy in containers.

---

## Where ForgeProxy keeps its files

| | Linux | Windows |
| --- | --- | --- |
| Settings and root CA (`settings.json`, `ca.crt`, `ca.key`) | `~/.config/forgeproxy` | `%APPDATA%\ForgeProxy` |
| Launched-browser profiles, temporary projects' traffic (`tmp`) | `~/.local/share/forgeproxy` | `%LOCALAPPDATA%\ForgeProxy` |
| Projects and reports (default) | `~/Documents` | `%USERPROFILE%\Documents` |

Set `FORGEPROXY_CONFIG_DIR` (or pass `--config`) to keep settings and the root CA somewhere else. On Linux the private key file is created with owner-only permissions.

> [!CAUTION]
> **Keep `ca.key` private.** Anyone holding it can impersonate any site to a client that trusts the CA. You can export the certificate (never the key), or regenerate the CA, from **Settings > Tools > Proxy**.

---

## License

Distributed under the Apache 2.0 License. See [LICENSE](LICENSE) for details.

Issue descriptions and remediation advice for the CWE numbers the scanner reports come from MITRE's [Common Weakness Enumeration](https://cwe.mitre.org), Copyright © The MITRE Corporation, used under the [CWE Terms of Use](assets/cwe/LICENSE). CWE is a trademark of The MITRE Corporation. After adding a check with a new CWE, run `python3 tools/update_cwe.py` to bring in its description.
