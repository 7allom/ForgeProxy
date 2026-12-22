# Quick Start & Architecture

## First Five Minutes

1. **Launch ForgeProxy** (`forgeproxy`). By default, the proxy listens on `127.0.0.1:8080` with HTTPS decryption enabled and interception off (pass-through recording).
2. **Open the managed browser** by clicking the browser icon in the top command bar (or via Command Palette `Ctrl+K` -> `Open browser`). ForgeProxy auto-detects installed Chromium-family browsers (Chrome, Chromium, Brave, Edge, Vivaldi, Thorium) or Firefox, launches an isolated profile pre-configured for `127.0.0.1:8080`, and pins ForgeProxy's Root CA SPKI for Chromium so HTTPS works immediately without installing a system certificate.
3. **Browse your target.** Recorded exchanges appear in **Proxy > HTTP history**, populate **Target > Site map**, and feed the **Dashboard** live passive audit.
4. **Set Target Scope.** Right-click an origin in **Proxy > HTTP history** or **Target > Site map** and choose **Add host to scope** so active tools, filtering, and scans stay focused on authorized hosts.
5. **Send to active tools.** Right-click any exchange and send it to **Repeater** (`Ctrl+R`), **Intruder** (`Ctrl+I`), **Organizer** (`Ctrl+O`), **Comparer**, **Decoder**, **Sequencer**, an **External Tool**, or **Open in Terminal**.

## Trusting the Root CA in External Clients

If you proxy a browser, mobile device, or CLI tool outside ForgeProxy's managed browser:

- **In-browser CA portal**: while routed through ForgeProxy, visit `http://forgeproxy/` (or `http://127.0.0.1:8080/` directly) to view the SHA-256 fingerprint and download `cacert.der` or `cacert.pem`.
- **Export from Settings**: open **Settings > Tools > Proxy > Root CA certificate** to export DER/PEM, import an existing CA certificate + private key, or regenerate the CA.

ForgeProxy generates an ECDSA P-256 + SHA-256 root CA (`CN=ForgeProxy Root CA`, valid 10 years) stored as `ca.crt` and `ca.key` (mode `0600` on Unix) in your configuration directory, and mints 30-day leaf certificates per SNI/host on demand (cached up to 1,000 entries).

## Workspace & Memory Architecture

ForgeProxy is designed to stay under a ~100 MB working set during large engagements:

- **Disk-backed SQLite `.forge` projects**: raw HTTP request and response bodies live on disk in SQLite WAL mode behind an 8 MiB in-memory LRU cache (`entries` table). Only compact metadata rows remain in RAM for instant scrolling and sorting.
- **Background batched writes**: captured traffic is coalesced on a writer thread (up to 128 operations / 15 ms window) so high-throughput scans and proxy traffic never stall the UI.
- **Indexed full-text search**: an embedded SQLite FTS5 virtual table (`entries_fts`) indexes headers and text bodies so traffic queries do not linearly scan every BLOB on disk.
- **Strict crate layering**: core primitives, networking, SQLite storage, Rhai scripting, proxy, scanner, tools, and project persistence are completely decoupled from the `egui` desktop UI, allowing the headless CLI (`forgeproxy <subcommand>`) to run the exact same engines.
