# Message Editor & Inspector

Almost every tab in ForgeProxy — **Proxy > Intercept**, **Proxy > HTTP history**, **Target**, **Repeater**, **Intruder**, **Logger**, and **Organizer** — shares the same HTTP message editor, viewer modes, Find & Replace bar, and collapsible **Inspector** side panel.

## View Modes

Every request and response pane lets you switch between view modes without altering the underlying bytes:

| Mode | What It Shows |
| --- | --- |
| **Pretty** | Syntax-highlighted HTTP start line, header names/values, and automatically formatted bodies for JSON (preserving key order), XML/HTML markup, GraphQL queries/variables, URL-encoded forms, and `multipart/form-data`. |
| **Raw** | Exact unformatted HTTP message text as sent or received on the wire, with line numbers and non-printable visibility. |
| **Hex** | Classic offset / hexadecimal byte grid / ASCII dump for inspecting binary bodies, framing, or encoding edge cases. |

Compressed responses (`gzip`, `deflate`, `br`, `zstd`) are decoded automatically for display and passive checks while preserving the wire bytes.

## Editing Messages

In editable panes (**Proxy > Intercept** and **Repeater**):

- Edit the request line, headers, or body directly; ForgeProxy automatically recalculates `Content-Length` when sending.
- Press `Ctrl+Shift+F` (`Cmd+Shift+F` on macOS) to open the inline **Find & Replace** bar inside the active message editor. Matches are highlighted across the pane, with match-case and regex toggles.
- Right-click any selection or message to send it to **Repeater** (`Ctrl+R`), **Intruder** (`Ctrl+I`), **Organizer** (`Ctrl+O`), **Comparer**, **Decoder**, or any registered external tool.

## Live Inspector Panel

Toggle the **Inspector** side panel at any time with `Ctrl+Shift+N` (`Cmd+Shift+N` on macOS) or **View > Inspector panel**:

- **Structured breakdown:** Automatically parses the active message into collapsible sections:
  - **Request attributes** (method, path, protocol version)
  - **Query parameters** (`?key=value`)
  - **Body parameters** (URL-encoded form fields, JSON keys, multipart fields)
  - **Request cookies** and **Set-Cookie** response attributes
  - **Request & response headers**
- **Interactive editing:** In editable panes (Intercept and Repeater), changing a parameter value or header in the Inspector writes the change straight back into the raw HTTP message.
- **Selection decoder:** Highlight any text in a message (such as a Base64 token, URL-encoded string, hex sequence, or JWT) and the Inspector immediately displays decoded previews in place without leaving the tab.
