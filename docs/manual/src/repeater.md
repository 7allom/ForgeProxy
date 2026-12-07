# Repeater

The **Repeater** tab is an interactive workbench for modifying, resending, and comparing individual HTTP/1.1, HTTP/2, and WebSocket messages.

## Sending & Editing Requests

- Send any message to Repeater from [Proxy](proxy.md), [Target](target.md), [Logger](logger.md), [Organizer](organizer.md), or [Interactor](interactor.md) with `Ctrl+R` (`Cmd+R` on macOS).
- Edit the raw HTTP request directly in the [Message Editor](editor-inspector.md) or modify parsed query/body/header/cookie fields inside the **Inspector** panel (`Ctrl+Shift+N`).
- Press **Send** or `Ctrl+Space` (`Cmd+Space` on macOS) to transmit the request.
- ForgeProxy automatically updates `Content-Length`, applies any active project **Match & Replace** rules, and honors active **Session Manager** rules for Repeater.

## Protocol & Transport Controls

Each Repeater tab lets you control transport behavior independently:

- **HTTP/1.1 vs. HTTP/2:** Switch between HTTP/1.1 and HTTP/2 (`h2` ALPN over HTTPS) per tab.
- **Follow redirects:** Automatically follow `3xx` responses when enabled, or inspect raw redirect responses when disabled.
- **Unpack compressed responses:** Automatically decode `gzip`, `deflate`, `br`, and `zstd` response bodies for readable inspection.
- **Target & Host sync:** Editing the target URL updates the `Host` header (and vice versa), while allowing you to override the `Host` header independently when testing virtual hosts.

## Tab Groups, History & WebSocket Replay

- Organize tabs into named **Tab groups** and rename tabs to keep complex investigations tidy.
- Step backward and forward through each tab's local request/response history to compare earlier attempts.
- Send captured WebSocket connections from **Proxy > WebSockets** to Repeater to compose and send new text or binary frames over a live WebSocket connection.
