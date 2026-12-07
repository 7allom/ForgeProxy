# Getting Started

## Installation

### Pre-built Binaries

Download the release archive for your platform from GitHub Releases and extract the `forgeproxy` executable (`forgeproxy.exe` on Windows) onto your `PATH`. ForgeProxy ships as a single native binary with no external runtime dependencies.

### Building from Source

Building from source requires a stable Rust toolchain. On Debian/Ubuntu Linux, install the desktop windowing headers first:

```bash
sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev
```

Then compile a release binary:

```bash
cargo build --release
```

The compiled executable is placed at `target/release/forgeproxy` (`target/release/forgeproxy.exe` on Windows).

## First Launch

Run `forgeproxy` with no arguments to open the desktop workstation:

1. ForgeProxy loads `settings.json` from the configuration directory (or creates defaults on first run).
2. The proxy listener starts automatically on `127.0.0.1:8080` (configurable under **Settings > Tools > Proxy** or via `--bind` / `--port`).
3. A local root CA key pair (`ca.crt` and `ca.key`) is generated once in the configuration directory with private file permissions (`0600` on Unix).

## Built-in Isolated Browser

The fastest way to inspect HTTPS traffic without modifying your everyday browser or OS trust store is the built-in browser launcher:

- Click the globe icon on the top command bar, click **Open browser** on the [Dashboard](dashboard.md), or run **Open browser** from the command palette (`Ctrl+K` / `Cmd+K`).
- ForgeProxy launches an isolated Chromium-based browser profile preconfigured with the active proxy address and an SPKI pin for the local root CA.
- Because the profile is isolated, your personal cookies, bookmarks, and system trust store remain untouched.

## Installing the CA Certificate Manually

If you prefer to route a separate browser, mobile device, or CLI client through ForgeProxy:

1. Point the client's HTTP and HTTPS proxy to `127.0.0.1:8080` (or your configured listener).
2. Download the CA certificate from `http://forgeproxy/` while proxied, or export `ca.crt` from **Settings > Tools > Proxy**.
3. Import `ca.crt` into your client or OS trust store:
   - **Firefox:** Open *Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import*, select `ca.crt`, and trust it to identify websites.
   - **Chromium / Chrome (Linux):** Open `chrome://certificate-manager` (or *Settings > Privacy and security > Security > Manage certificates*), select *Authorities*, and import `ca.crt`.
   - **macOS:** Open *Keychain Access*, drag `ca.crt` into the *login* or *System* keychain, double-click it, and set *When using this certificate* to *Always Trust*.
   - **Windows:** Double-click `ca.crt`, click *Install Certificate*, choose *Current User*, place it in *Trusted Root Certification Authorities*, and confirm.
   - **CLI tools (`curl`):** Pass `--proxy http://127.0.0.1:8080 --cacert /path/to/ca.crt`.

> **Security note:** Never share `ca.key` or commit it to version control. You can regenerate the local CA at any time from **Settings > Tools > Proxy**.
