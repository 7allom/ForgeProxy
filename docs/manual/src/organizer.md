# Organizer

**Organizer** (`Ctrl+Shift+O`) is a persistent project notebook for filing interesting HTTP exchanges into named collections with workflow status tags, color highlights, and analyst notes.

Send any exchange from **Proxy**, **Target**, **Repeater**, **Intruder**, or **Interactor** to Organizer by pressing `Ctrl+O` (`Cmd+O` on macOS) or choosing **Send to Organizer** from the right-click menu.

## Collections Sidebar

The resizable left **Collections** panel organizes saved items by topic:

- **Inbox**: default collection where every newly saved item lands (cannot be renamed or deleted).
- **+ New**: creates a custom collection (press `Enter` or click **Add**).
- **Rename / Delete**: right-click any custom collection for **Rename collection** or **Delete collection**. Deleting a collection never discards saved exchanges—any items inside it are automatically returned to **Inbox**.

## Filtering, Sorting & Inline Triage

- **Header filter bar**: displays the active collection's `showing/total` count, a live text filter (`Filter address or notes...` matching host, path, and notes), and **Highlighted** / **With notes** checkboxes.
- **Status pills**: filter by `All (N)`, **New**, **In progress**, **Postponed**, **Done**, or **Ignored**.
- **Static asset suppression**: common static asset extensions (scripts, stylesheets, images, fonts) are omitted from the table automatically.
- **Sortable columns & inline choosers**:
  - Click `#`, `Status`, `Highlight`, `Method`, `Host`, `Path`, `Status code`, or `Length` to sort ascending or descending, and navigate rows with `Up`/`Down` arrows.
  - Click a row's **Status** cell or **Highlight** swatch directly in the table to change its status or assign one of the 9 highlight colors without opening a dialog.
  - Single-line **Notes** can be edited inline inside the table row; multi-line notes display their first line with `…` and expand in the detail pane.

## Detail Pane & Cross-Tool Handoff

Click any row to open the resizable bottom detail pane (`Esc` or `×` to close):

- **Three-column workspace**: read-only **Request** viewer, **Response** viewer, and a full multiline **Notes** editor, plus an **Inspector** toggle button.
- **Action bar & context menu**: forward the exchange with **Send to Repeater**, **Send to Intruder**, **Send to Sequencer**, **Send to Comparer**, or **Send to Decoder**; move it between collections via **Move to**; run **External Tools** / **Open in Terminal**; or click **Remove**.
- **Storage**: Organizer metadata and raw request/response payloads (`organizer_payloads` table) are saved directly inside your `.forge` project file.

## Example: Tracking API Regression Cases on `http://localhost:3000`

1. While inspecting traffic to `http://localhost:3000/api/items?page=2` in **Proxy > HTTP history**, press `Ctrl+O` to bookmark an unexpected `500` or malformed JSON response.
2. Open **Organizer** (`Ctrl+Shift+O`), click **+ New** under **Collections** to create `Pagination QA`, and move the saved item into it via **Move to > Pagination QA**.
3. Set its status to **In progress**, add a note describing the query parameters that triggered the response, and click **Send to Repeater** later to re-verify once the local endpoint is updated.
