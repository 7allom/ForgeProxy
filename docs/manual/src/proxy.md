# Proxy

## Recipe: Intercept and Edit a Request in Flight

1. Add your target origin under **Target > Scope** (e.g. `https://app.example.test`).
2. Switch to **Proxy > Intercept** (`Ctrl+Shift+P`).
3. Enable **Only in scope** so background browser requests pass through uninterrupted.
4. Toggle **Intercept** on (`Ctrl+T` / `Cmd+T`).
5. Trigger an action in the browser (such as submitting a form or calling an API endpoint). The request pauses in the editor:
   ```http
   POST /api/profile HTTP/1.1
   Host: app.example.test
   Content-Type: application/json
   Content-Length: 27

   {"role":"user","name":"qa"}
   ```
6. Edit the request directly in the editor — or press `Ctrl+Shift+N` to open the **Inspector**, expand **Body parameters**, and edit a field there. ForgeProxy automatically recalculates `Content-Length` when `fix_length` is enabled (the default).
7. Press `Ctrl+F` (`Cmd+F`) to **Forward** the edited request, or `Ctrl+D` (`Cmd+D`) to **Drop** it.

## Recipe: Automatic Header or Body Rewrites (Match & Replace)

When you need to inject a header or rewrite a value on every request without pausing each one:

1. Open **Proxy > Match and replace** (or **Settings > Proxy** for global rules).
2. Add a rule, choosing:
   - **Target:** Request first line, Request header, Request body, Response header, or Response body.
   - **Match:** Literal text or regular expression.
   - **Replace:** Replacement text (supports regex capture groups).
   - **Scope:** All traffic, In-scope only, or a specific host pattern.
3. Enable the rule. It runs automatically on proxied traffic, **Repeater** requests, and `forgeproxy repeat --project engagement.forge`.

## Filtering & Searching HTTP History {#http-history}

**Proxy > HTTP history** stores all captured traffic in your `.forge` SQLite database and loads full bodies from disk only when you click a row:

- Filter by host, path, status class (`2xx`/`3xx`/`4xx`/`5xx`), MIME type, **Only in scope**, or free-text search.
- For programmatic filtering (for example, showing only `/api/` JSON responses larger than 1 KB), enable a **Traffic filter** script under **Automation > Scripts** (see [Scripting (Rhai)](scripting.md#traffic-filters)).
- Press `Ctrl+R`, `Ctrl+I`, or `Ctrl+O` on any selected row to send it straight to **Repeater**, **Intruder**, or **Organizer**.

## WebSockets & HTTP/2

- **HTTP/2:** When both the client and upstream server support ALPN `h2`, ForgeProxy negotiates HTTP/2 automatically and records exchanges in **HTTP history** with `HTTP/2` in the protocol column.
- **WebSockets:** Upgraded `101 Switching Protocols` connections appear in **Proxy > WebSockets** frame by frame. Toggle client-to-server (`intercept_ws_c2s`) or server-to-client (`intercept_ws_s2c`) frame interception in **Settings > Proxy**, or send a connection to **Repeater** to craft and send custom frames.

## Headless Proxy Capture (CLI)

To capture traffic on a remote host or inside a CI container without a GUI:

```bash
# Capture for 5 minutes on port 8081 into a .forge SQLite project
forgeproxy proxy --project capture.forge --bind 127.0.0.1 --port 8081 --duration 300
```

Omit `--duration` to run until `Ctrl+C` or `SIGTERM` (ForgeProxy flushes a snapshot every few seconds and performs a final clean save on shutdown, exiting `0`). Open `capture.forge` later in the desktop UI with `forgeproxy capture.forge`.
