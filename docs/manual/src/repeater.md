# Repeater

The **Repeater** tab is an interactive HTTP/1.1, HTTP/2, and WebSocket request workbench for manually modifying and resending individual messages.

## Sending & Editing Requests

- Send any request from [Proxy > HTTP history](proxy.md#http-history), [Target](target.md), [Logger](logger.md), or [Organizer](organizer.md) to Repeater with `Ctrl+R` (`Cmd+R` on macOS).
- Edit the raw request directly in the syntax-highlighted editor, or use the **Inspector** panel (`Ctrl+Shift+N`) to inspect and edit query parameters, headers, cookies, and decoded values.
- Press **Send** or `Ctrl+Space` (`Cmd+Space` on macOS) to dispatch the request.
- Toggle **HTTP/1.1** vs. **HTTP/2** per tab, and control redirect following and response body decompression.

## Tab Management & History

- Organize multiple Repeater tabs into named **Tab groups** and rename tabs to track test cases.
- Each tab maintains a linear request/response history so you can step backward and forward through previous iterations.
- Target host and `Host` header stay synchronized automatically unless you explicitly override the target URL.

## WebSocket Replay

Send captured WebSocket connections to Repeater to compose and transmit new text or binary frames over a live WebSocket connection and inspect incoming server frames.
