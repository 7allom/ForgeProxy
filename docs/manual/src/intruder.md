# Intruder

**Intruder** (`Ctrl+Shift+I`) runs parameterized HTTP request sweeps using lazy index math and SQLite-streamed results so large input iteration sets stay within ForgeProxy's memory budget.

Send any request from **Proxy**, **Target**, **Repeater**, or **Findings** to Intruder with `Ctrl+I` (`Cmd+I` on macOS), or run it headlessly with [`forgeproxy intruder`](cli.md#cli-intruder).

## Sub-Tabs & Layout

Intruder is split into two sub-tabs:

- **Configure**: top toolbar (matrix selector, **Start attack**, **Load…**, **Save…**), **Target** bar, central **Positions** request template editor, and right-hand **Payloads** configuration panel.
- **Results**: live progress bar, **Pause** / **Resume** / **Stop** controls, **Pop out** floating window button, **Export** menu (**CSV** or **HAR 1.2**), filter bar, sortable results table, and lower Request/Response detail pane.

## Parameter Substitution Matrices

Wrap each variable segment in the **Positions** editor with `§...§` markers:

- Select text and click **Add §** to mark a single value.
- Click **Auto §** to clear existing markers and wrap every query parameter, `Cookie` value, URL-encoded form field, and JSON string or scalar value automatically.
- Click **Clear §** to strip all markers.

Choose how marked positions combine with input iteration sets from the top-left dropdown:

| Matrix | Input Sets | Example (`§page§` and `§limit§` with `[1, 2]` and `[10, 50]`) |
| :--- | :--- | :--- |
| **Sniper** | 1 (shared) | `(1, default2)`, `(2, default2)`, `(default1, 1)`, `(default1, 2)` |
| **Battering ram** | 1 (shared) | `(1, 1)`, `(2, 2)` |
| **Pitchfork** | 1 per position | `(1, 10)`, `(2, 50)` (stops at shortest set) |
| **Cluster bomb** | 1 per position | `(1, 10)`, `(1, 50)`, `(2, 10)`, `(2, 50)` (Cartesian product) |

### Host & Content-Length Sync

- **Update Host header to match target**: enabled by default; editing **Target** updates `Host:` and vice versa. If the `Host` header itself contains `§` markers, editing **Target** leaves `Host:` untouched.
- **Content-Length**: recalculated automatically from the substituted body unless the `Content-Length` header line itself contains `§` markers, in which case your substituted header value is sent verbatim.

## Input Iteration Sets & Encoding

For **Pitchfork** and **Cluster bomb**, pick **Set 1..N** in the **Payloads** panel to configure each position's source independently.

### Position-Aware Encoding

The **Encoding** selector controls how substituted values are escaped before transmission:

- **Encode for its position** (`Auto`, default): percent-encodes values in the request line, `Cookie` header, and URL-encoded bodies; JSON-escapes values inside quoted JSON strings; strips `\r`/`\n` inside other headers; leaves raw bodies and JSON numbers unchanged.
- **URL-encode unsafe characters** (`UrlUnsafe`): percent-encodes all bytes outside `A-Z a-z 0-9 - _ . ~`.
- **Send raw** (`Raw`, `--raw-payloads` in CLI): substitutes values byte-for-byte.

### Input Sources

| Source | Controls & Behavior |
| :--- | :--- |
| **List** | Inline multiline editor (one value per line), **Presets** (`HTTP verbs`, `Parameter names`, `API routes`), **Load file…** (appends lines), and **Clear**. |
| **Numbers** | `From`, `To` (inclusive), non-zero `Step`, `Zero-pad to` (`0`–`20` digits), and optional `Prefix`. Computed by index without pre-allocating. |
| **Characters** | Deduplicated `Characters` alphabet, `Length` range (`1`–`16`), and optional `Prefix`. |
| **Combinations** | One slot per line with `|`-delimited choices and a `Joined by` separator (last slot varies fastest). |
| **File** | **Choose file…** streams non-empty lines from disk using sparse 512-line offset marks (`WordFile`), keeping multi-million-line files off RAM. |
| **Script** | Selects an enabled Rhai `InputGenerator` from **Automation > Scripts** and a `Count` (`1`–`1,000,000`), evaluating `fn item_at(index)` on demand (see [Rhai Scripting](scripting.md#input-generators)). |

### Processing Rules

Expand **Processing rules** to transform each generated value sequentially (`Up` to reorder, `×` to remove):
`Add prefix`, `Add suffix`, `URL encode`, `URL decode`, `Base64 encode`, `Base64 decode`, `HTML encode`, `HTML decode`, `Hex encode`, `Uppercase`, `Lowercase`, `MD5 hash`, `SHA-1 hash`, `SHA-256 hash`, and `Regex replace`.

## Baseline Comparison, Grep & Extraction

Expand **Analysis & grep** to highlight interesting responses automatically:

- **Compare against baseline response**: sends one unmodified request using the template's default values first, then flags rows (`Diff`) whose HTTP status, response byte length (>2% / 16-byte tolerance), or body similarity (<98%) differs.
- **Grep match**: substring or **Regex** rules (with optional label and **Case-sensitive** toggle) shown in the `Match` column.
- **Regex extract columns**: adds named columns populated with capture group `1` (or full match, up to 200 characters) from each raw response.

## Inspecting, Filtering & Exporting Results

In **Results** (or the **Pop out** window):

- **Filter bar**: free-text filter (matches input value, status, grep matches, extracted columns, and error text), status filter (`200`, `2xx`, `!404`, comma-separated), **Differs from baseline** pill, and **Grep matched** pill.
- **Sorting & navigation**: click any column header (`Request`, `Payload`, `Status code`, `Length`, `Time (ms)`, `Baseline`, `Match`, extract columns, `Error`) to sort ascending/descending. Navigate rows with `Up`/`Down` arrows and press `Esc` to close the detail pane.
- **Detail pane & handoff**: click a row to inspect the full Request and Response (with **Inspector** toggle) or send it directly to **Repeater**, **Comparer** (request or response), **Organizer**, **Copy cURL**, or registered **External Tools**.
- **Export & config sharing**: export filtered rows as **CSV** or **HAR 1.2**, or use **Save…** / **Load…** in **Configure** to share portable `AttackConfig` JSON files with `--attack-config`.

## Example: Checking Pagination & Cursor Responses on `http://localhost:3000`

To verify how a local API endpoint handles page numbers `1` through `25` and extract each page's `"next_cursor"` field:

1. Save the request template in `items-page.http`:
   ```http
   GET /api/items?page=§1§&limit=20 HTTP/1.1
   Host: localhost:3000
   Accept: application/json

   ```
2. Run the sweep from the CLI (or configure `Numbers` `1` to `25` in the GUI):
   ```bash
   forgeproxy intruder \
     --req items-page.http \
     --target http://localhost:3000 \
     --numbers 1:25 \
     --threads 4 \
     --baseline \
     --grep '"items":[]' \
     --extract 'next_cursor="next_cursor"\s*:\s*"([^"]*)"' \
     --project local-qa.forge
   ```
3. To test paired query combinations (`page` and `limit` together), pass `--pitchfork` or `--cluster-bomb` with multiple `--numbers` / `--wordlist` flags in position order.
