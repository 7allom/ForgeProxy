<div align="center">
  <img src="assets/logo.png" width="128" alt="ForgeProxy logo" />
  <h1>ForgeProxy</h1>
  <p>A fast, native HTTP/HTTPS intercepting proxy and web testing workbench written in Rust.</p>
  <p>
    <a href="https://github.com/7allom/ForgeProxy/actions/workflows/ci.yml"><img src="https://github.com/7allom/ForgeProxy/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/7allom/ForgeProxy/releases"><img src="https://img.shields.io/github/v/release/7allom/ForgeProxy?label=release" alt="Latest release" /></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/language-Rust-orange.svg" alt="Rust" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
  </p>
</div>

ForgeProxy is a single-binary desktop and CLI workbench for intercepting, inspecting, replaying, and auditing web and API traffic. It ships with no external runtime dependencies, keeps traffic disk-backed in SQLite project files for a low memory footprint, and runs headless in terminals and CI pipelines.

> [!WARNING]
> **Use responsibly.** Only test systems you own or have explicit permission to test.

---

## Features

- **Intercepting Proxy (HTTP/1.1, HTTP/2 & WebSockets)** — Hold and edit requests, responses, and WebSocket frames in flight; negotiate `h2` over TLS ALPN; launch an isolated browser with SPKI root-CA pinning; run multiple or invisible listeners; apply scoped Match & Replace rules; route through HTTP CONNECT/SOCKS5 upstream proxies with Basic/Bearer/Digest/NTLMv2 auth and mTLS client certificates.
- **Target, Site Map & Discovery** — Explore a hierarchical site map with per-branch insights, import OpenAPI/Swagger, Postman v2, HAR, and GraphQL introspection schemas, define include/exclude scope rules, and run recursive content discovery with soft-404 filtering.
- **Automated Scanner** — Passive and active vulnerability checks mapped to CWE, CVSS 3.1, OWASP Top 10, and ASVS; optional headless Chromium CDP crawling for SPAs; cookie jar, login macros, session refresh rules, and multi-identity access-control replay; scan profiles, triage tracking, and HTML, Markdown, SARIF 2.1.0, XML, and JSON reports.
- **Manual Testing Toolkit** — **Repeater** (HTTP/1.1 & HTTP/2, tab groups, WebSocket Replay), **Intruder** (Sniper, Battering Ram, Pitchfork, Cluster Bomb with lazy input generators, processing rules, grep/extract, and baseline diffing), **Interactor** (Interactsh OAST callbacks), **Sequencer**, **Decoder** & JWT Inspector, **Comparer**, **Logger**, **Organizer**, and **Inspector**.
- **Automation & Sandboxed Scripting** — Chain shell-free external tool pipelines, or author sandboxed **Rhai** scripts (`Automation > Scripts`) for live proxy hooks, custom passive/active checks, history filters, and lazy Intruder input generators with per-script least-privilege permissions.
- **Single-File `.forge` Projects** — Traffic bodies stay on disk in SQLite with autosave so long sessions stay fast and memory-light.

---

## Installation

### Pre-built binaries

Download the latest release from [GitHub Releases](https://github.com/7allom/ForgeProxy/releases):

| Platform | Architecture | Asset |
| --- | --- | --- |
| Linux | `x86_64` | `forgeproxy-linux-x86_64.tar.gz` |
| Windows | `x86_64` | `forgeproxy-windows-x86_64.zip` |

### Building from source

Requires a stable Rust toolchain ([rustup.rs](https://rustup.rs)). On Debian/Ubuntu, install the windowing libraries first (Windows requires no extra packages):

```bash
sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev
```

```bash
git clone https://github.com/7allom/ForgeProxy.git
cd ForgeProxy
cargo build --release
```

The compiled binary is at `target/release/forgeproxy` (`forgeproxy.exe` on Windows).

---

## Quickstart

1. **Launch ForgeProxy** — Starts the proxy listener on `127.0.0.1:8080` and creates (or loads) its local root CA automatically.
2. **Open the isolated browser** — Click the globe icon on the top bar (or **Open browser** on the Dashboard) to launch an isolated browser preconfigured with the proxy and CA pin. Your everyday browser profile and OS trust store are never modified.
3. **Scope and intercept** — Add your target under **Target > Scope**, enable **Only in scope** in **Proxy > Intercept**, and review captured traffic in **Proxy > HTTP history**.

> [!TIP]
> To proxy a different browser or CLI client, point its HTTP/HTTPS proxy to `127.0.0.1:8080` and download the root CA certificate from `http://forgeproxy/` (or export it from **Settings > Tools > Proxy**).

---

## Documentation

ForgeProxy ships with a full offline user manual bundled inside the binary:

- **Desktop GUI:** Press `F1`, choose **Help > Documentation** from the top-bar menu, or run **Open documentation** in the command palette (`Ctrl+K` / `Cmd+K`).
- **CLI:** Run `forgeproxy docs` (or `forgeproxy docs <page>`) to open the manual in your default browser, or `forgeproxy docs --no-open` to print its local path.

---

## CLI

Every subcommand runs headless and supports `--help` and `--json`.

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

With no subcommand, the flags below open the app or run an automation, as before:

Opening:
  <project.forge>        Open this project (the same as --project).
  --project <path>       Open this project. With --run-plan it is written back when the run
                         ends, and created if it is not there yet.
  --config <dir>         Read and write settings.json in this folder instead of the usual
                         one. For an isolated run on a build agent or in a container.
  --bind <host>          Listen for proxy traffic on this address instead of the saved one.
  --port <1-65535>       Listen on this port instead of the saved one.
  --target <url>         The address a run is made against. Without a run it is filled into
                         the Automation tab's target bar.

Running without a window:
  --list-plans           Print each saved pipeline with its number of steps, and exit.
  --run-plan <name>      Run this saved pipeline and exit. No display server is needed. The
                         name is matched exactly first, then ignoring capitals.
  --run-file <path>      Run the pipeline in this bundle file, using the programs the bundle
                         carries and falling back to the registered ones for any it does not.
                         Nothing has to be imported first. With --run-plan, that names which
                         of the bundle's pipelines to run.
  --tool <name>          Run one registered program and exit.
  --req <path>           A file holding the raw request the run is about, for {req_file} and
                         for a program given the request on its input.
  --res <path>           The same for the raw response, and for {res_file}.
  --var KEY=VALUE        A value the templates reach as {var:KEY}. May be given more than
                         once, and applies to --run-plan, --run-file and --tool alike.
  --report <path>        Write the issues the run ends with to this file (.xml, .json,
                         .sarif, .md, or HTML by default).
  --fail-on-findings     Exit 2 when the run finishes having reported one issue or more.

Sharing programs and pipelines:
  --import <path>        Register what a bundle file holds, and exit.
  --on-conflict <word>   What to do with a name already registered, when importing: rename
                         (the default), replace, or skip.
  --export <name>        Write the pipeline or program of this name out as a bundle, and exit.
                         A pipeline takes every program its steps run with it, so the file
                         stands on its own.
  --export-all           Write every program and pipeline out as one bundle, and exit.
  --out <path>           Where --export and --export-all write to.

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
# Headless proxy capture into a project file
forgeproxy proxy --project capture.forge --port 8080

# Crawl and scan with SARIF output and baseline diffing for CI
forgeproxy scan https://staging.example.com --crawl --baseline prev.sarif --report findings.sarif --fail-on medium

# Replay a raw request over HTTP/2
forgeproxy repeat --req request.txt --target https://staging.example.com --http2

# Iterate an input set with baseline diffing and regex extraction
forgeproxy intruder --req search.txt --wordlist terms.txt --baseline --only-diff --extract "id=id=(\d+)"

# Recursive content discovery
forgeproxy discover https://staging.example.com/api --wordlist routes.txt --ext ",.json" --depth 2 --json
```

---

## Storage & Security

| Data | Linux | Windows |
| --- | --- | --- |
| Settings & Root CA (`settings.json`, `ca.crt`, `ca.key`) | `~/.config/forgeproxy` | `%APPDATA%\ForgeProxy` |
| Browser profiles & temporary capture data | `~/.local/share/forgeproxy` | `%LOCALAPPDATA%\ForgeProxy` |
| Projects & reports (default) | `~/Documents` | `%USERPROFILE%\Documents` |

Override the config directory with `FORGEPROXY_CONFIG_DIR` or `--config <dir>`.

> [!CAUTION]
> **Keep `ca.key` private.** Anyone with access to your root CA private key can mint trusted certificates for clients that trust it. You can regenerate or export only the public certificate from **Settings > Tools > Proxy**.

---

## Development

```bash
# Type-check all targets (bin and tests)
cargo check --all-targets

# Run the unit and integration test suites
cargo test

# Refresh bundled CWE descriptions after adding a check with a new CWE
python3 tools/update_cwe.py
```

---

## License

Licensed under the Apache 2.0 License. See [LICENSE](LICENSE) for details.

Weakness descriptions and remediation guidance are sourced from MITRE's [Common Weakness Enumeration](https://cwe.mitre.org), Copyright © The MITRE Corporation, used under the [CWE Terms of Use](assets/cwe/LICENSE). CWE is a trademark of The MITRE Corporation.
