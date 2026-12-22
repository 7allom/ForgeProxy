# Repeater & WebSocket Replay

**Repeater** (`Ctrl+Shift+R`) lets you edit and resend individual HTTP requests or WebSocket frames repeatedly and inspect the exact response.

## HTTP Mode

- **Multiple tabs & groups**: open as many tabs as needed (`+` or right-click **Send to Repeater** `Ctrl+R`), rename/reorder tabs, and organize related tabs into named **Groups**.
- **Group send**: send all tabs in a group either **Sequentially** or in **Parallel** (using a synchronized release barrier for race-condition testing).
- **Sending**: click **Send** or press `Ctrl+Space` (`Cmd+Space` on macOS). Running requests can be cancelled mid-flight.
- **Protocol selector**: per-tab choice of **Auto** (ALPN negotiates `h2` or `HTTP/1.1`), **HTTP/1.1**, or **HTTP/2** (requires HTTPS ALPN `h2`).
- **Identity switcher**: when [User Identities](authentication.md#user-identities-multi-user-testing) are configured, an **Identity:** dropdown appears in the toolbar so you can replay the same request as `Primary (request as-is)`, `Anonymous (strip auth)`, or any enabled identity without duplicating the tab.
- **Options**:
  - **Update Content-Length**: automatically recalculates `Content-Length` on send (disable when testing smuggling or raw framing).
  - **Follow redirects** / **Unpack compressed responses** (configurable defaults in **Settings > Tools > HTTP Client**).
  - **Match & Replace & Session rules**: enabled project rules and matching `SessionRule`s (cookie jar, injected headers, automatic macro refresh on expiry) apply on send.
- **Per-tab history**: navigate backward and forward through up to 50 previous sends per tab (persisted in SQLite `repeater_history`).
- **Inline JWT Inspector**: right-click a JWT in a Repeater request/response to inspect, edit claims, and re-sign in a modal without leaving the tab.
- **Context actions**: right-click inside the editor to encode/decode selections, **Copy as cURL**, **Add manual finding…**, **Open in Terminal**, or run **External Tools** (with `{selection}` populated from highlighted text).

## WebSocket Replay Mode

Toggle the **WebSocket** mode switch at the top of Repeater to test WebSocket endpoints directly:

- **Connect / Disconnect**: establish a standalone RFC 6455 client connection (`ws://` or `wss://`, with custom handshake headers) or attach to an active proxied connection.
- **Send frames**: compose and transmit `Text`, `Binary`, `Ping`, or `Pong` frames and view the live bidirectional frame log.
- **Frame iterator**: iterate a frame template over an input set to test sequential WebSocket messages.
