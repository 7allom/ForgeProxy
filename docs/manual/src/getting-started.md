# Getting Started

This chapter walks you from zero to capturing and modifying live HTTPS traffic in under two minutes.

## 1. Install or Build

Download a release archive for Linux or Windows and place `forgeproxy` (`forgeproxy.exe`) on your `PATH`, or build from source:

```bash
# Debian/Ubuntu windowing libraries (not needed on Windows or macOS)
sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev

cargo build --release
./target/release/forgeproxy --version
```

## 2. First Capture in 60 Seconds

1. Start ForgeProxy:
   ```bash
   forgeproxy
   ```
   On startup, ForgeProxy automatically binds the proxy listener to `127.0.0.1:8080` and creates a local root CA (`ca.crt` and `ca.key`, mode `0600` on Unix) in your configuration directory.
2. Click the **globe icon** in the top bar (or press `Ctrl+K` / `Cmd+K` and run **Open browser**).
   - ForgeProxy launches an isolated Chromium-based browser profile preconfigured with `--proxy-server=127.0.0.1:8080` and an SPKI pin for your local CA.
   - Your personal browser profile and OS certificate store are untouched.
3. Browse to your target application (for example `https://app.example.test`).
4. Open **Target > Scope** (`Ctrl+Shift+T`, then **Scope**), click **Add** under **Include**, and enter `https://app.example.test`.
5. Open **Proxy > HTTP history** (`Ctrl+Shift+P`, then **HTTP history**) and check **Only in scope** to hide unrelated browser traffic.
6. Press `Ctrl+S` (`Cmd+S` on macOS) to save the session as a single-file SQLite project (`engagement.forge`).

## 3. Proxying Another Browser or CLI Client

If you want to capture traffic from Firefox, a mobile device, or `curl`:

1. Point the client's HTTP and HTTPS proxy to `127.0.0.1:8080`.
2. While proxied, download your local CA certificate directly from:
   ```text
   http://forgeproxy/
   ```
   (Or export `ca.crt` from **Settings > Proxy**.)
3. Trust `ca.crt` in your client:
   - **curl:**
     ```bash
     curl --proxy http://127.0.0.1:8080 --cacert ~/.config/forgeproxy/ca.crt https://app.example.test/api/health
     ```
   - **Firefox:** *Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import* → select `ca.crt` → check *Trust this CA to identify websites*.
   - **macOS:** Open *Keychain Access*, drag `ca.crt` into *login*, double-click it, expand *Trust*, and set *When using this certificate* to *Always Trust*.
   - **Windows:** Double-click `ca.crt` → *Install Certificate* → *Current User* → *Place all certificates in the following store* → *Trusted Root Certification Authorities*.

> **Never share `ca.key`:** Your local CA private key can sign certificates for any host trusted by that client. You can regenerate the CA pair at any time under **Settings > Proxy**.
