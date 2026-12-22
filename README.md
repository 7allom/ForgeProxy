<div align="center">
  <img src="assets/logo.png" width="128" alt="ForgeProxy logo" />
  <h1>ForgeProxy</h1>
  <p>A fast, native HTTP/1.1, HTTP/2, and WebSocket intercepting proxy and API testing workbench written in Rust.</p>
  <p>
    <a href="https://github.com/7allom/ForgeProxy/actions/workflows/ci.yml"><img src="https://github.com/7allom/ForgeProxy/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/7allom/ForgeProxy/releases"><img src="https://img.shields.io/github/v/release/7allom/ForgeProxy?label=release" alt="Latest release" /></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/language-Rust-orange.svg" alt="Rust" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
  </p>
</div>

ForgeProxy is a single-binary cross-platform desktop and headless CLI workbench for intercepting, searching, replaying, comparing, and auditing HTTP/HTTPS, HTTP/2, and WebSocket traffic. It runs without external runtime dependencies, keeps captured payloads disk-backed in SQLite `.forge` project files for a sub-100 MB memory footprint, and provides full CLI parity for local debugging and CI pipelines.

> [!WARNING]
> **Use responsibly.** Only test systems and services you own or have explicit authorization to test.

---

## Highlights

- **Intercepting Proxy (HTTP/1.1, HTTP/2 & WebSockets)** — Hold and edit requests, responses, and WebSocket frames in flight; negotiate `h2` over TLS ALPN; launch an isolated managed browser with SPKI root-CA pinning (with `localhost` proxying enabled out of the box); configure multiple or invisible listeners; apply scoped Match & Replace rules; route through HTTP CONNECT or SOCKS5 upstream proxies with `Basic`, `Bearer`, `API Key`, `Digest`, `NTLMv2`, and per-host mTLS client certificates.
- **Unified FTS5 Traffic Search, Site Map & Discovery** — Filter **Proxy > HTTP history** (across all tools) and **Target > Site map** with SQLite FTS5 full-text queries, keyed filters (`host:`, `path:`, `status:`, `header:`, `json:`, `/regex/`), inline autocomplete, and 3-tier saved presets; import OpenAPI 3.x / Swagger 2.0 (JSON or YAML), Postman Collections v2, HAR 1.2, and GraphQL introspection schemas; define include/exclude scope rules; run recursive route discovery with soft-404 baseline filtering.
- **Authentication, Browser Sign-In & Multi-User Sessions** — Capture sessions from history (`Use as session…`), correlate multi-step login macros (`Create login macro…` or OAuth2 presets), sign in interactively or record replayable browser login steps over Chromium CDP (with RFC 6238 TOTP and in-memory runtime secrets), sync live Proxy cookies/tokens, and replay traffic across named **User Identities** in Repeater and Scanner.
- **Automated Scanner & Unified Findings Triage** — 67 check definitions (28 passive + active checks across `PassiveOnly`, `Light`, `Standard`, and `Thorough` intensities) backed by an offline MITRE CWE 4.21 catalog; optional headless Chromium CDP crawling for SPAs and built-in Interactsh OAST verification; unified **Dashboard > Findings** triage (`SARIF 2.1.0`, `ForgeJSON`, and `Nuclei JSONL` import; HTML, Markdown, SARIF 2.1.0, JSON, and XML export).
- **Interactive Testing & Analysis Workspaces** — **Repeater** (HTTP/1.1 & HTTP/2, tab groups, sequential/parallel barrier send, identity switcher, WebSocket Replay), **Intruder** (`Sniper`, `Battering ram`, `Pitchfork`, `Cluster bomb` parameter substitution matrices with lazy input iteration sets, processing rules, grep/extract, and baseline diffing), **Interactor** (pure-Rust encrypted Interactsh OAST client), **Sequencer** (Shannon entropy, transition/sequence correlation, compression, and FIPS 140-2 bit tests), **Decoder & JWT Inspector** (17 codecs, 10 hashes/HMACs, `HS256`/`384`/`512`, `RS256`, `ES256`, and `alg: none` verify & re-sign), **Comparer** (two-phase Patience word diff with **Ignore dynamic** + byte diff), **Organizer** (collections, status tags, notes), and dockable **Inspector** (structured parameters, inline header editing, Auto-Decoder).
- **External Tools, Terminal Handoff & Rhai Scripting** — Execute shell-free external tools in the integrated streaming `Runs` console or a system terminal, open a zero-config interactive shell (`Open in Terminal` exporting `$URL`, `$HOST`, `$REQ`, `$RES`, `$URLS`, `$HOSTS`, `$PROXY`, `$CA_CERT`), or write sandboxed **Rhai** scripts (`TrafficHook`, `PassiveCheck`, `ActiveCheck`, `TrafficFilter`, `InputGenerator`) with least-privilege per-script permissions.

---

## Installation

### Pre-built Releases

Download archives and native installers (`.deb`, `.dmg`, `-setup.exe`, `.tar.gz`, `.zip`) from [GitHub Releases](https://github.com/7allom/ForgeProxy/releases).

### Building from Source

Requires a stable Rust toolchain ([rustup.rs](https://rustup.rs)). On Debian/Ubuntu, install the X11/XKB development headers first (macOS and Windows require no extra system packages):

```bash
sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev
```

```bash
git clone https://github.com/7allom/ForgeProxy.git
cd ForgeProxy
cargo build --release --locked
```

The compiled binary is written to `target/release/forgeproxy` (`target\release\forgeproxy.exe` on Windows). Packaging scripts for `.deb`, `.dmg`, and Inno Setup `.exe` installers live under [`packaging/`](packaging/).

---

## Quickstart

1. **Start ForgeProxy** (`forgeproxy`) — Binds the proxy listener on `127.0.0.1:8080` and initializes (or loads) your local ECDSA P-256 Root CA.
2. **Launch the managed browser** — Click the browser icon on the top bar (or run **Open browser** from `Ctrl+K` / `Cmd+K`). ForgeProxy opens an isolated browser profile pre-configured for `127.0.0.1:8080` (including `localhost` traffic) and pins its Root CA SPKI without touching your everyday browser profile or OS trust store.
3. **Inspect, replay & compare** — Filter captured requests in **Proxy > HTTP history** (`host:localhost:3000 mime:json`), press `Ctrl+R` (`Cmd+R`) to tweak headers or query parameters (`?page=2` -> `?page=3`) in **Repeater**, and send responses to **Comparer** (`Ctrl+Shift+M`) with **Ignore dynamic** enabled to diff JSON payloads side by side.

> [!TIP]
> To proxy an external browser, mobile device, or CLI client, point its HTTP/HTTPS proxy to `127.0.0.1:8080` and download `cacert.der` or `cacert.pem` from `http://forgeproxy/` (or export it under **Settings > Tools > Proxy**).

---

## Offline Manual

ForgeProxy embeds its complete user manual inside the binary—no network connection or local server is needed:

- **Desktop GUI:** Press `F1`, click any `?` help icon in workspace and Settings headers, choose **Documentation** from the top-bar `...` menu, or run **Open documentation** in the Command Palette (`Ctrl+K` / `Cmd+K`).
- **CLI:** Run `forgeproxy docs` (or `forgeproxy docs <slug>`, e.g. `forgeproxy docs search`) to open a chapter in your browser, or `forgeproxy docs --no-open` to print its local path.

---

## Command-Line Interface

Every subcommand runs headlessly without a display server and supports `--help`.

```text
$ forgeproxy --help
ForgeProxy -- a web-testing workbench.

Usage:
  forgeproxy [<subcommand>] [options] [<project.forge>]

Subcommands (each takes --help of its own):
  scan       Crawl and audit a URL for issues.
  intruder   Replay a request with a wordlist in its marked positions.
  repeat     Send one raw request and show the response.
  proxy      Run the intercepting proxy with no window, into a project.
  sequence   Measure the randomness of a set of tokens.
  decode     Run text through a chain of decoder transforms.
  discover   Enumerate routes under a base URL with soft-404 filtering.
  tool       List, run, import, or export external tools.
  docs       Open the bundled offline user manual in the default browser.

With no subcommand, the flags below open the desktop app:

Opening:
  <project.forge>        Open this project (the same as --project).
  --project <path>       Open this project at startup.
  --config <dir>         Read and write settings.json in this folder instead of the usual
                         one. For an isolated run on a build agent or in a container.
  --bind <host>          Listen for proxy traffic on this address instead of the saved one.
  --port <1-65535>       Listen on this port instead of the saved one.
  --target <url>         Pre-fill the Automation tab's target bar on startup.

Other:
  --tab <name>           Open on this tab.
  --light                Open in the light theme.
  --screenshot <path>    Draw a few frames, save a picture of the window, and exit.
  -h, --help             Print this and exit.
  -V, --version          Print the version and exit.

Flags take their value either way round: --port 8080 and --port=8080 are the same.

Exit codes:
  0  Everything asked for went as it should.
  1  The command line was wrong, or the run did not finish.
  2  --fail-on-findings was given and the run reported at least one issue.
```

### Examples

```bash
# Record local HTTP/HTTPS & WebSocket traffic headlessly into a .forge project
forgeproxy proxy --project local-qa.forge --port 8080

# Replay a raw HTTP request against http://localhost:3000 with modified query params
sed 's/?page=2/?page=3/' request.http | forgeproxy repeat --req - --target http://localhost:3000

# Check how an endpoint handles pages 1..25 and flag responses differing from baseline
forgeproxy intruder --req items.http --target http://localhost:3000 --numbers 1:25 --baseline --only-diff

# Unwrap a URL-encoded, Base64URL-encoded pagination cursor or JWT
forgeproxy decode url-decode,base64url-decode --input "eyJwYWdlIjoyLCJsaW1pdCI6MjB9"

# Discover JSON routes under http://localhost:3000/api with soft-404 filtering
forgeproxy discover http://localhost:3000/api --wordlist routes.txt --ext ",.json" --depth 2 --json

# Seed endpoints from OpenAPI, audit, diff against a SARIF baseline, and gate CI on Medium+
forgeproxy scan http://localhost:3000 --from-openapi openapi.yaml --baseline prev.sarif --report findings.sarif --fail-on medium

# Run a registered external tool headlessly
forgeproxy tool run "curl: Replay request" --target "http://localhost:3000/api/items?page=2"
```

---

## Storage & Security

| Data | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Settings & Root CA (`settings.json`, `ca.crt`, `ca.key`) | `~/.config/forgeproxy` | `~/Library/Application Support/ForgeProxy` | `%APPDATA%\ForgeProxy` |
| Managed browser profiles, offline manual & private temp files | `~/.local/share/forgeproxy` | `~/Library/Application Support/ForgeProxy` | `%LOCALAPPDATA%\ForgeProxy` |

Override the configuration directory for any invocation with `--config <dir>` or `FORGEPROXY_CONFIG_DIR`.

> [!CAUTION]
> **Keep `ca.key` private.** Anyone with access to your Root CA private key can mint certificates trusted by clients that have imported `ca.crt`. Private files (`ca.key`, `settings.json`, temporary handoff files) are created with owner-only permissions (`0600`) on Unix.

---

## Development

```bash
# Type-check all workspace binaries and libraries with warnings denied
RUSTFLAGS="-D warnings" cargo check --workspace --bins --lib --locked

# Run all unit and integration tests across the workspace
RUSTFLAGS="-D warnings" cargo test --workspace --all-targets --locked

# Refresh bundled MITRE CWE metadata if IssueDef CWE mappings change
python3 tools/update_cwe.py
```

---

## License

Licensed under the Apache 2.0 License. See [LICENSE](LICENSE) for details.

Weakness descriptions and remediation guidance are sourced from MITRE's [Common Weakness Enumeration](https://cwe.mitre.org), Copyright © The MITRE Corporation, used under the [CWE Terms of Use](assets/cwe/LICENSE). CWE is a trademark of The MITRE Corporation.
