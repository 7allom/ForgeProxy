# Message Editor & Inspector

Every HTTP workspace in ForgeProxy—**Proxy > Intercept**, **Proxy > HTTP history**, **Target**, **Repeater**, **Intruder**, **Interactor**, **Organizer**, and **Dashboard > Findings**—shares the same syntax-highlighted HTTP message viewer/editor, inline Find & Replace bar, and dockable **Inspector** panel.

## Message View Modes & Pane Toolbar

Read-only message panes display a header bar with view switches and quick actions without altering the underlying wire bytes:

| Mode | Behavior |
| :--- | :--- |
| **Raw** | Exact HTTP start line, headers, and body text with line numbers and semantic syntax highlighting (`GET`/`POST`/`DELETE` method colors, status-code badges, header names/values, `name=value` parameters, and `§...§` Intruder lozenges). |
| **Pretty** | Formats JSON (preserving key order), XML/HTML, GraphQL, `application/x-www-form-urlencoded`, and `multipart/form-data` bodies automatically. Compressed responses (`gzip`, `deflate`, `br`, `zstd`) are unpacked for display. |
| **Hex** | 16-byte offset, hexadecimal byte grid, and ASCII dump of the raw wire bytes for binary payloads and framing checks. |
| **GraphQL** | Appears automatically when a request contains a GraphQL operation; re-indents the GraphQL document with formatted JSON variables underneath. |

*(Set your preferred opening mode and monospace font size under **Settings > Display**.)*

### Pane Toolbar Controls

- **Size & line counter**: displays `N B · M ln` on wide panes.
- **Find** (`Ctrl+Shift+F` / `Cmd+Shift+F`): opens the inline search bar for the focused or hovered pane, with **Match case** (`Aa`), **Regular expression** (`.*`), match counter (up to `10,000+`), and previous/next match navigation. Editable panes also expose inline **Replace** and **Replace all** controls.
- **Wrap**: toggles soft line wrapping per pane (outside **Hex** mode).
- **Copy** menu (or `…` overflow menu on narrow split panes): **Copy message**, **Copy body**, and **Copy as cURL** (for requests).
- **Large-message guard**: messages exceeding `display_limit_kib` (default `256 KiB`, configurable up to `4,096 KiB` in **Settings > Display > Storage and limits**) render the prefix read-only with a **Show full message** banner button so multi-megabyte bodies never stall the UI.

## Editing Messages & In-Place Conversions

In editable request/response panes (**Proxy > Intercept**, **Repeater**, **Intruder**, and **Sequencer**):

- Highlight any text and right-click to transform the selection in place:
  - `URL-encode key characters` / `URL-encode all characters` / `URL-decode`
  - `Base64-encode` / `Base64-decode`
  - `HTML-encode` / `HTML-decode`
- Right-click also provides **Send to Repeater** (`Ctrl+R`), **Send to Intruder** (`Ctrl+I`), **Send to Organizer** (`Ctrl+O`), **Send to Comparer**, **Send to Decoder**, **Copy as cURL**, **Add manual finding…**, **Open in Terminal**, and registered **External Tools** (populating `{selection}` when text is highlighted).

## Inspector Side Panel

Toggle the right-docked **Inspector** panel (`260`–`560 px` wide) with `Ctrl+Shift+N` (`Cmd+Shift+N` on macOS), the **Inspector** button on a workspace toolbar, or the top-bar `...` menu.

### Structured Sections & Filtering

Use the `Filter...` box at the top of the Inspector to narrow keys and values across all parsed sections:

- **Request attributes**: `Method`, `Path`, and `Protocol`.
- **Query parameters**: URL-decoded `?key=value` pairs from the request target.
- **Body parameters**: URL-decoded form fields or top-level JSON object keys.
- **GraphQL**: operation kind, operation name, and extracted GraphQL metadata when present.
- **Cookies**: `Request (Cookie)` pairs and `Response (Set-Cookie)` entries with parsed `Path`, `Secure`, `HttpOnly`, `SameSite`, and `Max-Age` attributes.
- **Headers**: request headers and `RESPONSE` headers (click the hover copy icon or right-click any row for **Copy value** or **Copy name and value**).
- **Response attributes & Response body (JSON)**: status metadata plus flattened dotted/indexed JSON fields (`items[0].id`, `meta.page`, up to 4 levels / 128 entries).

### Interactive Header Editing

When inspecting an editable request in **Repeater** or **Proxy > Intercept**:

- Click **+ Add header** under **Headers** to append a new header line (validated against RFC 7230 token rules with CR/LF stripped).
- Right-click any request header row in the Inspector and choose **Edit header** or **Delete header** to update the raw HTTP message cleanly while preserving its line endings.

### Auto-Decoder

Click any key/value row in the Inspector—or highlight a substring such as a Base64 cursor, URL-encoded parameter, or JWT inside the active message editor—and the **Auto-Decoder** section at the bottom of the Inspector immediately displays decoded preview cards with one-click **Copy** and **Decoder** (opens the value in **Decoder**) buttons.

## Example: Inspecting Headers & Parameters on `http://localhost:3000`

1. Select a `GET http://localhost:3000/api/items?page=2&filter=status%3Aactive` exchange in **Proxy > HTTP history** and press `Ctrl+Shift+N` to open the **Inspector**.
2. Review the URL-decoded `filter = status:active` entry under **Query parameters** and flattened JSON fields under **Response body (JSON)**.
3. Press `Ctrl+R` to send the exchange to **Repeater**, right-click a request header in the **Inspector** to **Edit header** (for example changing `Accept-Language` or adding `X-Debug: 1` via **+ Add header**), and press `Ctrl+Space` to compare the updated response.
