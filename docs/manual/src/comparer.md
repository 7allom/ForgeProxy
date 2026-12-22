# Comparer

**Comparer** (`Ctrl+Shift+M`) computes synchronized side-by-side diffs between any two HTTP requests, responses, binary payloads, or pasted text snippets.

## Loading & Selecting Items

1. Right-click a row or message selection in [Proxy > HTTP history](proxy.md#http-history-unified-traffic-log), [Target](target.md), [Repeater](repeater.md), [Intruder](intruder.md), or [Organizer](organizer.md) and choose **Send request to Comparer** / **Send response to Comparer**, or click **Paste** in the Comparer toolbar to add text manually.
2. Each added item is appended to both **Item 1** (left list) and **Item 2** (right list), automatically selecting the two newest entries (`#`, `Label`, `Length`; non-UTF-8 items are tagged `(binary)`).
3. Use **Swap** to flip **Item 1** and **Item 2**, **Remove** to delete the active pane's selected item, or **Clear** to empty the list.
4. Click **Compare words** (or double-click a row) or **Compare bytes** to open the resizable comparison window.

## Side-by-Side Comparison Window

Both **Item A** and **Item B** share a single synchronized vertical scroll offset and fixed row height so aligned lines stay on the exact same horizontal plane from top to bottom.

### Words Mode (Two-Phase Patience Diff)

- **Structure-aware pairing**: Phase 1 runs Patience diff over lines, pairing HTTP start lines with start lines, matching header names case-insensitively (`Cache-Control` vs. `cache-control`), and pairing body lines that share at least 50% word similarity. Unpaired additions or deletions insert blank filler rows on the opposite side so subsequent lines stay level. Phase 2 diffs tokens and punctuation delimiters (`{`, `}`, `[`, `]`, `:`, `,`, `"`, `?`, `&`, `=`, etc.) inside paired lines.
- **Ignore dynamic**: enable **Ignore dynamic** to normalize volatile per-request values before diffing:
  - Dynamic headers (`Date`, `Expires`, `ETag`, `Last-Modified`, `Age`, `X-Request-Id`, `X-Correlation-Id`, `X-Trace-Id`, `X-Amzn-RequestId`, `X-Amzn-Trace-Id`, `CF-Ray`, `X-Runtime`, `Server-Timing`, `Report-To`, `NEL`)
  - ISO-8601 timestamps, UUIDs, compact JWTs, 32+ character hex digests, and `csrf` / `nonce` / `state` / `token` fields
- **Size ceiling**: items larger than `256 KiB` automatically switch to **Bytes** mode (`Item exceeds 256 KB — byte diff active.`).

### Bytes Mode

- Displays 16-byte offset / hex / ASCII dump rows side by side.
- Buffers up to `1 MiB` align insertions and deletions with Myers sequence diff (bounded by a `250 ms` frame budget); larger buffers compare offset-by-offset in linear time.

### Difference Navigation

- Click **Previous** or **Next** to step through hunks (wrapping around from the last difference back to the first).
- The active difference is centered in both viewports, marked with `>` in the line-number/offset gutter, and underlined to distinguish it from surrounding **Added**, **Deleted**, and **Modified** highlights.

## Example: Comparing Paginated JSON Responses on `http://localhost:3000`

1. In **Repeater**, send `GET /api/items?page=2 HTTP/1.1` against `http://localhost:3000`, right-click the response pane, and choose **Send to Comparer**.
2. Change the query parameter to `?page=3`, press `Ctrl+Space` to send again, and send the second response to **Comparer**.
3. Open **Comparer** (`Ctrl+Shift+M`), click **Compare words**, and check **Ignore dynamic** so changing `Date` and `X-Request-Id` headers collapse away and only the differing JSON items, cursors, and pagination metadata are highlighted.
