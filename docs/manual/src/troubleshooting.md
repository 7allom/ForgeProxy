# Troubleshooting & Packaging

## Capturing `http://localhost:3000` Traffic in Browsers

- **Managed browser (`Open browser`)**: works automatically. ForgeProxy passes `--proxy-bypass-list=<-loopback>` to Chromium-family browsers and sets `network.proxy.allow_hijacking_localhost = true` (with `network.proxy.no_proxies_on = ""`) in Firefox's isolated `user.js` profile so `localhost` and `127.0.0.1` requests route through the proxy.
- **External browsers**: browsers bypass proxies for `localhost` and `127.0.0.1` by default. Pass `--proxy-bypass-list="<-loopback>"` when launching Chromium manually, or enable `network.proxy.allow_hijacking_localhost` in Firefox `about:config`.

## TLS & Certificate Errors

### Untrusted Certificate Warning in the Browser

1. Prefer **Open browser** on the top bar: Chromium-family browsers trust ForgeProxy's Root CA via `--ignore-certificate-errors-spki-list=<spki>` without modifying your OS trust store or disabling normal TLS validation for other certificates.
2. For external browsers, mobile devices, or CLI clients, visit `http://forgeproxy/` (or `http://127.0.0.1:8080/`) while routed through the proxy to download `cacert.der` / `cacert.pem`, or export it from **Settings > Tools > Proxy**.
3. If you clicked **Regenerate CA**, delete the previous `ForgeProxy Root CA` entry from external client trust stores and import the new certificate.

### `502 Bad Gateway` on Self-Signed Local or Staging HTTPS Servers

By default, ForgeProxy verifies upstream TLS certificates (`protocol.verify_upstream_tls = true`). When testing a local server with a self-signed certificate (such as `https://localhost:3000`):

- **Desktop GUI**: uncheck **Verify upstream server certificates** under **Settings > Network > Upstream TLS** (flip the card header to **Project** to scope this relaxation strictly to the current `.forge` project).
- **CLI**: pass `--insecure` to `forgeproxy scan`, `forgeproxy repeat`, or `forgeproxy discover`.

### Certificate-Pinned Clients

If a thick client or mobile app rejects ForgeProxy's leaf certificate due to certificate pinning, add its hostname (`exact.host`, `*.domain`, or `.domain`) under **Settings > Tools > Proxy > TLS pass-through** so ForgeProxy tunnels those connections as opaque TCP.

## Proxy Port Already in Use

If `127.0.0.1:8080` is already bound by another service:

- Start on an alternate port with `forgeproxy --port 8081` (or `forgeproxy proxy --project qa.forge --port 8081`), or
- Change the saved primary port under **Settings > Tools > Proxy > Proxy listeners**.

## Managed Browser & Linux Confined Packages

- ForgeProxy searches for `google-chrome-stable`, `google-chrome`, `chromium`, `chromium-browser`, `brave-browser`, `brave`, `microsoft-edge-stable`, `vivaldi-stable`, `thorium-browser`, and `firefox` (plus `/Applications` and `~/Applications` bundles on macOS and `%ProgramFiles%` / `%LOCALAPPDATA%` on Windows).
- Native Chrome builds are preferred over confined Ubuntu Snap `chromium` wrappers because sandboxed packages can block profile directories outside `$HOME`. To use a custom binary or profile location, set **Executable** and **Profile directory** under **Settings > Tools > Proxy > Browser**.

## Terminal Handoff & Headless / SSH Documentation

- **`Open in Terminal` on Linux**: honors `$TERMINAL` first, then probes `kitty`, `alacritty`, `wezterm`, `konsole`, `gnome-terminal`, `xfce4-terminal`, and `xterm`. Set `export TERMINAL=<emulator>` if you use a different terminal.
- **Offline manual without a browser**: running `forgeproxy docs` over SSH or on a headless machine prints `Manual: <path>` to stdout and exits `0` even when no browser can be launched. Pass `--no-open` to skip browser launch explicitly, or `--dir <path>` to extract into a specific folder. If the default application data directory is read-only, ForgeProxy falls back to `<temp_dir>/forgeproxy/manual/`.

## Building from Source & Native Packaging

### Compiling from Source

Requires a stable Rust toolchain (`cargo build --release --locked`).

- **Debian / Ubuntu windowing headers**:
  ```bash
  sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev
  ```
- **macOS & Windows**: no extra system packages are required beyond the standard platform SDK.

### Platform Installers (`packaging/`)

| Platform | Script / Definition | Output & System Integration |
| :--- | :--- | :--- |
| **Linux (`.deb`)** | `packaging/linux/build-deb.sh <version> <binary> <out.deb>` | Installs `/usr/bin/forgeproxy`, `forgeproxy.desktop`, hicolor icons (`16x16`–`512x512`), and registers the `.forge` MIME type (`application/x-forgeproxy-project`). |
| **macOS (`.dmg`)** | `packaging/macos/build-dmg.sh <version> <binary> <out.dmg>` | Assembles `ForgeProxy.app` (`Info.plist`, `ForgeProxy.icns` via `iconutil`) and creates a compressed `UDZO` disk image via `hdiutil`. |
| **Windows (`.exe`)** | `packaging/windows/forgeproxy.iss` (Inno Setup) | Builds `forgeproxy-windows-x86_64-setup.exe` with Start Menu / optional Desktop shortcuts and `.forge` file association (`ForgeProxy.Project`). |
