# Proxy, History & WebSockets

The **Proxy** workspace (`Ctrl+Shift+P`) manages live traffic interception, unified HTTP history across all tools, WebSocket inspection, Match & Replace rules, and quick proxy settings.

## Intercept

- Toggle interception with the **Intercept** button or `Ctrl+T` (`Cmd+T` on macOS).
- When a message is held:
  - **Forward** (`Ctrl+F`): sends the (optionally edited) message onward.
  - **Forward & intercept response**: forwards the request and holds its matching response.
  - **Drop** (`Ctrl+D`): aborts the exchange.
- Configure which messages are held (requests, responses, skipping media/binary responses, WebSocket client-to-server / server-to-client frames, skipped file extensions, in-scope only, and automatic `Content-Length` updates) in **Proxy > Proxy settings** or **Settings > Tools > Proxy**.
- WebSocket upgrade handshakes are never held by Intercept and bypass Match & Replace so `Sec-WebSocket-Key` is never corrupted. When WebSocket frame interception is enabled, `Sec-WebSocket-Extensions` is stripped to keep frame editing safe from `permessage-deflate` desynchronization.

## HTTP History (Unified Traffic Log)

**Proxy > HTTP history** displays traffic captured by the Proxy as well as requests sent by **Repeater**, **Scanner**, **Intruder**, **Sequencer**, and **Discovery**.

- **Tool filter**: defaults to `Proxy` (hiding the `Tool` column for a cleaner view). Switch to `All tools` (which reveals the `Tool` column) or any specific tool present in history.
- **Unified query bar**: filter with full-text FTS5 terms, keyed filters (`host:`, `status:`, `json:`, etc.), `/regex/`, and saved presets. See [Traffic Search & Query Language](search.md).
- **Quick filters**: `Scope only` toggle, `Filter` popover (hide static assets, hide browser noise, hide failed/no-response, status classes `2xx`–`5xx`, highlighted only, annotated only), and **Pause/Resume capture**.
- **Multi-select**: `Shift+click` selects a contiguous range; `Ctrl/Cmd+click` toggles individual rows. Multi-selected rows can be sent together to **Create login macro…**, **Open in Terminal** (exporting `$URLS` / `$HOSTS`), or batch **External Tools** (`{urls_file}`, `{hosts_file}`).
- **Export**: export visible or all history as **HAR 1.2** or **CSV**, or right-click any row for **Copy as cURL**.
- **Context menu**: add/remove scope, highlight (9 colors), add comments/tags, send to Repeater/Intruder/Sequencer/Organizer/Comparer/Decoder, **Add manual finding…**, **Use as session…**, **Create login macro…**, **Open in Terminal**, and **External tools**.

## WebSockets

**Proxy > WebSockets** records every text and binary frame (including `permessage-deflate` decompressed payloads) across all proxied WebSocket connections.

- Filter by host/payload, inspect individual frames in the message viewer, and right-click to send to **Repeater** (WebSocket Replay mode), **Comparer**, **Decoder**, or **Organizer**.
- Live frames can also be injected into an active WebSocket connection from Repeater's WebSocket mode.

## Match and Replace

**Proxy > Match and replace** modifies HTTP traffic automatically as it flows through the proxy (and optionally Repeater/CLI when a project is loaded).

- **5 rule types**: `Request first line`, `Request header`, `Request body`, `Response header`, `Response body`.
- **Behavior**: supports literal or regex matching, case-sensitivity toggle, `In scope only` toggle, and host pattern filtering.
  - Leaving **Match** blank on a header rule appends the header (deduplicated case-insensitively).
  - Leaving **Replace** blank on a header rule removes matching header lines.
  - Response bodies are automatically decompressed when response body rules are active, and `Content-Length` is reconciled.
- ForgeProxy ships 12 disabled starter rules. For programmatic or stateful rewrites, use a Rhai `TrafficHook` script in [Rhai Scripting](scripting.md).

## Proxy Settings & Listeners

**Proxy > Proxy settings** mirrors the core listener controls from **Settings > Tools > Proxy**:

- **Primary listener** (`127.0.0.1:8080` by default) and **Additional listeners** (each configurable with bind interface, port, **Invisible/transparent mode**, redirect host/port, and force-TLS). Non-loopback bindings display a security warning.
- **TLS & HTTP/2**: toggle HTTPS MITM decryption, HTTP/2 ALPN (`h2`), and **TLS pass-through** host patterns (`exact`, `*.domain`, `.domain`) for pinned apps that must tunnel opaquely.
- **Connection limits**: up to `512` concurrent connections (`503` above cap); single header lines up to `64 KiB` and total head up to `256 KiB` (`431` when exceeded); request bodies up to `64 MiB` (`413` when exceeded); responses exceeding `32 MiB` or streaming past `1.5 s` switch to chunked streaming to keep RAM flat.
