# External Tools & Terminal Handoff

**Automation > External tools** (`Ctrl+Shift+A`) lets you register command-line programs and run them directly on any captured exchange, message selection, or Site Map branch—either inside ForgeProxy's streaming console or in your native system terminal—and provides zero-config **Open in Terminal** shell handoff across the UI.

## Registering & Configuring External Tools

Open **Automation > External tools**:

- **Sidebar controls**: click **+ New** to create a blank entry, **Preset** to add a starter definition (`jq: Pretty-print exchange`, `curl: Replay request`, `nuclei: Template scan`, `ffuf: Path discovery`, `sqlmap: Request check`), or `…` to **Duplicate**, **Delete**, **Import…** (displays a review table before registering), or **Export…** JSON tool definitions. Use `Search…` to filter by label or executable name.
- **Shell-free direct execution**: in **Console** mode, ForgeProxy splits the argument template into `argv` tokens (`'...'`, `"..."`, and `\` escapes) and expands placeholders *within* each token in a single pass—no `/bin/sh` or `cmd.exe` shell sits in between, so URLs containing spaces, `;`, or `$()` are passed literally as data.

### Program Editor Fields

| Field | Behavior |
| :--- | :--- |
| **Menu label** / **Description** | Label shown in right-click **External tools** menus and optional summary note. |
| **Program** | Executable name on `PATH` or full path chosen with **Browse…**. |
| **Arguments** & **Insert:** chips | Argument template; click any chip below the box to insert a placeholder at the cursor. |
| **Give it on input** | Standard input payload: `Nothing`, `Raw request`, `Raw response`, or `JSON envelope` (`method`, `url`, `scheme`, `host`, `port`, `path`, `request`, and `response` headers/body). |
| **Launch in** | `Console` (integrated streaming output console) or `Terminal` (system terminal window). |
| **Edit args before running** | Opens the **Quick-Launch** dialog before execution so you can adjust arguments, stdin, proxy routing, or launch mode for a single run without altering the saved definition. |
| **Route via ForgeProxy** | Sets `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, and `REQUESTS_CA_BUNDLE` (when not already set in your environment) so external HTTP clients route through the active ForgeProxy listener and trust its Root CA. |
| **Timeout (seconds)** | Per-run limit from `1` to `3600` seconds (default `60`). |
| **Findings format** | In `Console` mode, optionally parse `stdout` as `ForgeProxy JSON` (click **Copy sample JSON schema** for the schema), `SARIF 2.1.0`, or `Nuclei JSONL` and merge results into **Dashboard > Findings**. |

### Argument Placeholders

| Placeholder | Value |
| :--- | :--- |
| `{url}` | Full target URL |
| `{origin}` | `scheme://host` (plus port when non-default) |
| `{host}` | Hostname (plus `:port` when present) |
| `{path}` | Request path and query string |
| `{req_file}` / `{res_file}` | Private temporary file holding the raw HTTP request / response |
| `{selection}` | Highlighted text in the active message editor |
| `{proxy}` | Active ForgeProxy listener URL (for example `http://127.0.0.1:8080`) |
| `{ca_cert}` | Path to ForgeProxy's `ca.crt` PEM file |
| `{urls_file}` / `{hosts_file}` | Private temporary file containing deduplicated URLs / origins from a multi-row or Site Map branch selection |

### Command Preview, Console & `Runs` Drawer

- **Command preview & target bar**: below the editor, pick a recent exchange or enter a target URL to preview the exact resolved `$ <program> <args>` line before clicking **Run**.
- **Streaming console & bottom drawer**: both the lower console in **Automation** and the global **Runs** tab in the bottom drawer (`Ctrl+J`) track up to `200` runs (persisted to the `.forge` file's `tool_runs` table) with **Combined**, **Standard output**, **Standard error**, and **Imported findings** views, ANSI SGR color rendering, line filtering (**Find** / `Ctrl+F`), and plain-text **Copy**. Clicking an entry in **Imported findings** jumps straight to that finding in **Dashboard > Findings**.

## Zero-Config `Open in Terminal`

Right-click any exchange, multi-row selection, or Site Map branch and choose **Open in Terminal** to open an interactive shell pre-loaded with context environment variables—without registering a tool first:

- **Single exchange**: exports `$URL`, `$HOST`, `$REQ` (path to raw request file), `$RES` (path to raw response file when present), `$PROXY`, and `$CA_CERT`.
- **Multi-row or Site Map branch**: exports `$URLS` and `$HOSTS` (paths to deduplicated newline-delimited files), `$PROXY`, and `$CA_CERT`.
- **Terminal detection**:
  - **Linux**: `$TERMINAL` if set, otherwise `kitty`, `alacritty`, `wezterm`, `konsole`, `gnome-terminal`, `xfce4-terminal`, or `xterm`.
  - **macOS**: `Terminal.app` (`open -a Terminal`).
  - **Windows**: Windows Terminal (`wt.exe`), PowerShell (`pwsh.exe` / `powershell.exe`), or `Command Prompt` (`cmd.exe`).
- **Temporary file hygiene**: handoff files are created with owner-only permissions inside ForgeProxy's private data directory (`<data_dir>/tmp`), removed automatically when the terminal session closes, and swept on exit.

## Example: Inspecting & Replaying `http://localhost:3000` Responses

1. Add the **jq: Pretty-print exchange** preset under **Automation > External tools**, right-click a `GET http://localhost:3000/api/items?page=2` row in **Proxy > HTTP history**, and run it to inspect the structured request/response JSON envelope in **Runs**.
2. Or right-click the row and choose **Open in Terminal** to query the local endpoint interactively through ForgeProxy:
   ```bash
   curl -s -x "$PROXY" "$URL" | jq '.items | length'
   ```
3. From CI or a terminal, manage and run registered tools headlessly with [`forgeproxy tool`](cli.md#cli-tool):
   ```bash
   forgeproxy tool list
   forgeproxy tool run "curl: Replay request" --target "http://localhost:3000/api/items?page=3"
   forgeproxy tool export --out team-tools.json
   ```
