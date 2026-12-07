# Proxy

The **Proxy** tab is the core traffic engine of ForgeProxy. It intercepts, decrypts, modifies, and records HTTP/1.1, HTTP/2, and WebSocket traffic while keeping captured bodies disk-backed in your `.forge` SQLite project file.

## How Interception Works

When a client connects to a ForgeProxy listener (`127.0.0.1:8080` by default):

1. **Plain HTTP** requests are parsed directly, checked against scope, Match & Replace rules, and Rhai traffic hooks, optionally held in **Intercept**, and forwarded upstream.
2. **HTTPS (`CONNECT`)** tunnels check the **TLS Pass-Through** list first. Pass-through hosts are tunnelled opaquely without decryption. For all other hosts, ForgeProxy dynamically signs an in-memory leaf certificate using your local root CA (`rcgen`) and negotiates either `h2` (HTTP/2) or `http/1.1` over TLS ALPN (`rustls`).
3. **WebSocket upgrades** (`101 Switching Protocols`) transition the tunnel into a frame-by-frame WebSocket relay that records and optionally intercepts text and binary frames in both directions.
4. **Special host `http://forgeproxy/`:** Visiting `http://forgeproxy/` through the proxy serves your local root CA certificate (`ca.crt`) directly for quick browser or device import.

## Intercept

Use **Proxy > Intercept** to pause live requests and responses before they continue:

- Toggle interception with the **Intercept** switch or `Ctrl+T` (`Cmd+T` on macOS).
- Enable **Only in scope** so background browser noise passes straight through while requests matching [Target > Scope](target.md#scope) are held.
- While a message is held:
  - Edit headers, method, path, or body directly in the [Message Editor](editor-inspector.md), or tweak parsed fields in the **Inspector** (`Ctrl+Shift+N`).
  - Press **Forward** (`Ctrl+F` / `Cmd+F`) to send the modified message onward.
  - Press **Drop** (`Ctrl+D` / `Cmd+D`) to abort the exchange cleanly.
  - Use the action menu to send the held request straight to **Repeater**, **Intruder**, or **Organizer** before forwarding.

## HTTP History

Every proxied exchange is written into the `.forge` SQLite database and shown in **Proxy > HTTP history**:

- **Live filtering:** Filter by text search, host, status code class (`2xx`, `3xx`, `4xx`, `5xx`), MIME type, **Only in scope**, or any enabled [Rhai Traffic Filter](scripting.md#traffic-filters) script.
- **Sorting & inspection:** Click any column header (`#`, Host, Method, URL, Status, Length, MIME, Time) to sort. Selecting a row loads its full request and response from disk into the split viewer below.
- **Color highlights & notes:** Tag notable rows with colors or comments, or send them to **Repeater** (`Ctrl+R`), **Intruder** (`Ctrl+I`), **Organizer** (`Ctrl+O`), or **Comparer**.
- **Low memory footprint:** Because full message bodies stay on disk in SQLite and are loaded only when selected, long sessions with tens of thousands of requests remain well under 100 MB of RAM.

## WebSockets History

The **WebSockets** sub-tab logs every WebSocket frame captured through the proxy:

- Shows direction (client → server or server → client), opcode (text/binary), payload length, and timestamp.
- Selecting a frame displays its payload in Pretty/Raw/Hex views and lets you send the connection to **Repeater** for interactive frame replay.

## Match and Replace

**Proxy > Match and replace** automates repetitive request/response edits without manually holding traffic in Intercept:

- **Targets:** Request first line, request header, request body, response header, or response body.
- **Matching:** Literal substring or regular expression (with capture-group replacement).
- **Scoping:** Apply to all traffic, in-scope traffic only, or a specific host pattern.
- **Enable/disable:** Toggle individual rules on or off live; rules are also honored by **Repeater** and `forgeproxy repeat --project <file>`.

## Listeners, Upstream Proxies & HTTP/2

Configure advanced proxy routing under **Settings > Proxy** and **Settings > Network**:

- **Multiple & invisible listeners:** Listen on additional interfaces or ports, or enable invisible mode for clients that cannot use an explicit HTTP proxy setting.
- **Upstream HTTP CONNECT & SOCKS5:** Chain ForgeProxy to a corporate proxy, SSH tunnel, or local router with Basic, Bearer, Digest, or NTLMv2 authentication.
- **mTLS client certificates:** Attach per-host client certificates for upstream servers requiring mutual TLS.
- **Headless capture:** Run `forgeproxy proxy --project capture.forge --port 8080` to capture traffic on a server or CI runner without a GUI (see [CLI Reference](cli.md#cli-proxy)).
