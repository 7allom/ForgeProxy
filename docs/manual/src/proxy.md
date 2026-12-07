# Proxy

The **Proxy** tab controls live HTTP/1.1, HTTP/2, and WebSocket interception, traffic history, and automatic rewrite rules.

## Intercept

The **Intercept** sub-tab lets you pause and edit messages in flight before they reach the server or browser:

- Toggle interception with the **Intercept** button or `Ctrl+T` (`Cmd+T` on macOS).
- When a message is held, edit the request line, headers, or body directly in the message editor (or adjust parameters in the **Inspector** panel).
- Press `Ctrl+F` (`Cmd+F`) to **Forward** the edited message, or `Ctrl+D` (`Cmd+D`) to **Drop** it.
- Enable **Only in scope** to hold only requests matching your [Target > Scope](target.md#scope) rules.

## HTTP History

The **HTTP history** sub-tab records proxied exchanges into the active `.forge` SQLite store:

- Filter by host, path, status code, MIME type, in-scope status, search text, or custom [Rhai Traffic Filter](scripting.md) scripts.
- Sort by any column header and inspect requests/responses in Raw, Pretty (JSON, XML, HTML, GraphQL, form), or Hex views.
- Send any selected entry onward to [Repeater](repeater.md) (`Ctrl+R`), [Intruder](intruder.md) (`Ctrl+I`), [Organizer](organizer.md) (`Ctrl+O`), [Comparer](comparer.md), or [Decoder](decoder.md).

## WebSockets History

The **WebSockets** sub-tab captures upgraded WebSocket connections and individual text/binary frames in both directions (client-to-server and server-to-client), with timestamped inspection and replay support.

## Match and Replace

The **Match and replace** sub-tab defines automatic rewrite rules applied to proxied traffic (and optionally Repeater):

- Match on request headers, request bodies, request first lines, response headers, or response bodies using literal text or regular expressions.
- Scope rules to all traffic, in-scope traffic only, or specific host patterns.
- Toggle individual rules on or off without deleting them.

## Listeners, Upstream Proxies & HTTP/2

Under **Settings > Tools > Proxy** and **Settings > Network**:

- **Listeners:** Run the primary listener (`127.0.0.1:8080` by default) plus additional listeners on other ports or interfaces, including invisible-proxy mode for non-proxy-aware clients.
- **HTTP/2:** ForgeProxy negotiates `h2` over TLS ALPN when both client and upstream support it, and records HTTP/2 exchanges seamlessly in history.
- **Upstream & SOCKS5:** Route outbound traffic through an HTTP CONNECT or SOCKS5 upstream proxy with optional Basic, Bearer, Digest, or NTLMv2 authentication and mTLS client certificates.
- **TLS Pass-Through:** Bypass MITM interception for pinned or excluded hostnames so their TLS handshake passes straight through untouched.
