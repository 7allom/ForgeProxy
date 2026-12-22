# Projects, Storage & Configuration

ForgeProxy separates **engagement data** (stored in `.forge` project files) from **user preferences** (stored in `settings.json`).

## Configuration & Data Directories

By default, ForgeProxy uses standard OS paths:

| Platform | Configuration (`settings.json`, `ca.crt`, `ca.key`) | Data (managed browser profiles, offline manual) |
| :--- | :--- | :--- |
| **Linux / Unix** | `$XDG_CONFIG_HOME/forgeproxy` or `~/.config/forgeproxy` | `$XDG_DATA_HOME/forgeproxy` or `~/.local/share/forgeproxy` |
| **macOS** | `~/Library/Application Support/ForgeProxy` | `~/Library/Application Support/ForgeProxy` |
| **Windows** | `%APPDATA%\ForgeProxy` | `%LOCALAPPDATA%\ForgeProxy` |

Override the configuration directory for any GUI or CLI invocation with:
- `--config <dir>` on the command line, or
- the `FORGEPROXY_CONFIG_DIR` environment variable.

Private files (`settings.json`, `ca.key`, temporary request/response files) are created atomically with owner-only permissions (`0600` files, `0700` directories) on Unix, and symlink targets are refused.

## `.forge` Project Files

Every project is a SQLite database (WAL mode, current schema version `5`, `ProjectFile` format `5`, 4 GiB size guard).

### Temporary vs. Disk Projects

- **Temporary project**: created automatically when you start ForgeProxy without a `.forge` file. Stored in a temporary SQLite database and cleaned up on exit (you are prompted to save before quitting if temporary data exists).
- **Disk project**: created via **Project > New project...** or **Save project as...**, or opened from the CLI (`forgeproxy engagement.forge` / `--project`). Disk projects auto-save metadata every 30 seconds (`Ctrl+S` saves immediately).

### What a `.forge` File Stores

- **SQLite tables** (disk-backed, streamed on demand):
  - `entries` + `entries_fts`: HTTP/HTTPS request/response metadata, raw bodies, and FTS5 full-text index.
  - `websocket_messages`: captured WebSocket frames.
  - `tool_runs`: bounded history of completed external tool runs (up to `200` runs; keeps `32 KiB` per stream for `stdout`/`stderr` in the console record, while reading up to `4 MiB` for findings parsing).
  - `intruder_results`: streamed Intruder attack rows.
  - `repeater_history`: per-tab Repeater send history (up to 50 entries per tab).
  - `organizer_payloads`: raw request/response bodies for Organizer items.
- **Project metadata (`meta` table)**:
  - Target scope rules, Match & Replace rules, TLS pass-through hosts, skipped file extensions, and default interception state.
  - Scan tasks, imported findings, triage statuses/notes/severity overrides, and scan profiles.
  - Authentication state: Cookie Jar, Login Macros, Session Rules, Proxy Sync config, User Identities, and Scanner form login. *(Runtime secrets `{{secret:*}}` and `{{totp}}` are never written to disk.)*
  - Repeater tabs/groups, Intruder configuration, Interactor session/payloads/interactions, Sequencer settings, Comparer items, Decoder/JWT state, Discovery config, and per-project saved filter presets.
  - Per-project **Overrides** (see below).

## User Settings & Project Overrides

User preferences live in `settings.json` (debounced write every 1.5 seconds). Certain settings can also be overridden per project inside the `.forge` file via **Overrides** (marked in **Settings**):

- Theme (Dark / Light Workstation)
- HTTP client timeout and Proxy read timeout
- Upstream proxy configuration and per-host routing rules
- Platform authentication rules (`Basic`, `Bearer`, `Digest`, `NTLM`, `API Key`)
- Client TLS certificates (mTLS)
- Upstream TLS certificate verification toggle

You can also load a saved JSON configuration file into the current session via **Project > Load configuration file...** or **Settings > Manage settings**.

## Storage Limits

Configure capture limits in **Settings > Display > Storage and limits**:

- **Max entries**: default `50,000` (range `1,000`–`500,000`).
- **Full-history behavior**: either **Evict oldest** (FIFO) or **Pause capture** when the cap is reached.
- **Max body KiB**: maximum body size retained per message (default `10,240` KiB / 10 MiB; range `64`–`102,400` KiB).
- **Display limit KiB**: maximum message size rendered in the UI editor (default `256` KiB; range `32`–`4,096` KiB).
