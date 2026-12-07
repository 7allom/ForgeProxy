# Projects & Configuration

ForgeProxy separates per-engagement data (`.forge` project files) from user-wide defaults (`settings.json`).

## Project Files (`.forge`)

A `.forge` file is a single SQLite database storing:

- Captured HTTP/1.1, HTTP/2, and WebSocket traffic (with bodies kept on disk so runtime memory stays low).
- Site map structure and target scope rules.
- Discovered issues, triage status, and notes.
- Repeater tabs, Intruder configurations, Organizer items, Match & Replace rules, and session rules.
- Optional project-level setting overrides.

You can open a project directly from the command line (`forgeproxy path/to/engagement.forge` or `forgeproxy --project path/to/engagement.forge`) or from the **Project** chip in the top command bar (**New project...**, **Open project...**, **Save project**, **Save project as...**).

## Configuration & Data Directories

By default, ForgeProxy stores user-wide configuration (`settings.json`, `ca.crt`, `ca.key`) and application data (isolated browser profiles, extracted offline manual) in standard OS directories:

| Platform | Configuration Directory | Application Data Directory |
| --- | --- | --- |
| **Linux** | `$XDG_CONFIG_HOME/forgeproxy` (default `~/.config/forgeproxy`) | `$XDG_DATA_HOME/forgeproxy` (default `~/.local/share/forgeproxy`) |
| **macOS** | `~/Library/Application Support/ForgeProxy` | `~/Library/Application Support/ForgeProxy` |
| **Windows** | `%APPDATA%\ForgeProxy` | `%LOCALAPPDATA%\ForgeProxy` |

Default project saves and exported reports use the platform's Documents directory (`dirs::document_dir()`).

## Isolating Configuration (`FORGEPROXY_CONFIG_DIR` & `--config`)

For CI jobs, containers, or isolated testing profiles, override the configuration directory with either:

- The `--config <dir>` flag (supported on the top-level command and headless subcommands).
- The `FORGEPROXY_CONFIG_DIR` environment variable.

When `--config <dir>` is passed, ForgeProxy sets `FORGEPROXY_CONFIG_DIR` before reading `settings.json` or loading the root CA.

## User Settings vs. Project Overrides

Global preferences live in `settings.json` and cover:

- **Proxy:** primary and additional listeners, TLS pass-through hosts, interception defaults, and Match & Replace rules.
- **Network:** upstream HTTP/SOCKS5 proxies, DNS overrides, timeouts, retries, and client TLS (mTLS) certificates.
- **Authentication:** platform authentication profiles and credentials.
- **Display & Hotkeys:** Light/Dark Workstation theme, UI scaling, and custom keyboard bindings.
- **Automation & Interactor:** external tool definitions, automation pipelines, and out-of-band relay settings.

Project-scoped overrides stored inside a `.forge` file take precedence over global `settings.json` defaults while that project is open, in both the desktop GUI and headless CLI subcommands. You can also load a standalone configuration file via **Project > Load configuration file...**.
