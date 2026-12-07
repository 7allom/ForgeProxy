# Settings Reference

Open the **Settings** window with `Ctrl+,` (`Cmd+,` on macOS), the gear icon on the top bar, or **Open settings window** in the command palette (`Ctrl+K` / `Cmd+K`).

## User Settings vs. Project Overrides

ForgeProxy maintains two layers of configuration:

1. **User settings** (`settings.json` in your configuration directory) apply across every project.
2. **Project overrides** (stored inside the active `.forge` SQLite file) override specific settings only while that project is open, in both the desktop GUI and headless CLI subcommands.

Project-scoped cards show an override indicator and let you reset individual cards back to user defaults.

## Settings Pages

### Proxy

- **Primary listener:** Bind address (`127.0.0.1` by default) and port (`8080` by default).
- **Additional listeners:** Add extra bind/port listeners (including invisible-proxy mode for non-proxy-aware clients).
- **Root CA management:** Export `ca.crt` for manual browser/client import, view the active CA fingerprint/SPKI pin, or regenerate the local CA key pair.
- **TLS Pass-Through:** List hostnames whose TLS traffic bypasses MITM decryption and tunnels directly to the origin.
- **HTTP Match and Replace rules:** Global rewrite rules applied across proxied traffic (and Repeater when enabled).

### Scanner

- Default crawl depth (`4`), maximum crawled pages (`1500`), scan intensity (`passive`, `light`, `standard`, `thorough`), and scan profile defaults.
- Passive and active check toggles and out-of-band (OAST) settle time (`2000 ms` default).

### Intruder

- Default worker concurrency (`10` threads), inter-request delay, retries (`2`), and automatic `429`/`503` backoff behavior.

### Repeater

- Default redirect-following policy, response decompression (`unpack`), and HTTP/2 preference.

### Sequencer

- Default live-capture sample count and token-extraction defaults.

### Authentication

- **Platform authentication profiles:** Configure HTTP Basic, Bearer, Digest, or NTLMv2 credentials scoped to target host patterns.
- **Form login & session defaults:** Manage reusable login credentials and authentication rules shared across the proxy, Repeater, and Scanner.

### Network > Connections

- **Upstream proxy:** Route outbound requests through an HTTP CONNECT or SOCKS5 proxy (`host:port`) with optional authentication.
- **DNS overrides:** Map hostnames to custom IP addresses without modifying the system `hosts` file.
- **Timeouts & retries:** Per-request timeout (`15 s` default), retry count (`2`), and rate-limit backoff controls.

### Network > TLS

- **Upstream certificate verification:** Toggle strict TLS verification vs. permissive mode for lab/self-signed servers.
- **Client certificates (mTLS):** Configure per-host PKCS#12 / PEM client certificates and private keys for mutual TLS endpoints.

### Interactor

- Default out-of-band relay server URL, optional authorization token, and auto-poll interval.

### External Tools

- Register shell-free external programs (executable path, argument template with `{url}`, `{req_file}`, `{res_file}`, `{var:KEY}`, working directory, timeout) and assemble multi-step **Automation pipelines**.

### Display

- Switch between **Dark Workstation** and **Light Workstation** themes and adjust **Display scaling** (`0.8x` to `2.0x`) for HiDPI screens.

### Hotkeys

- Interactive shortcut table backed by the single `ACTIONS` registry. Click any binding to capture a new chord, see live clash warnings if two actions share a chord, or reset individual or all shortcuts to defaults.
