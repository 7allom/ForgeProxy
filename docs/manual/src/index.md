# ForgeProxy Manual

ForgeProxy is a native, cross-platform desktop and headless CLI intercepting proxy and web-testing workbench written in Rust. It captures, inspects, replays, and audits HTTP/1.1, HTTP/2, and WebSocket traffic while keeping captured message bodies disk-backed in SQLite `.forge` project files.

> **Responsible use:** Only test systems you own or have explicit written authorization to test.

## How to Use This Manual

This manual is bundled directly inside the `forgeproxy` binary and opens locally over `file://` without network access or a local web server:

- **From the desktop UI:** Press `F1`, choose **Help > Documentation** from the top-bar overflow menu (`...`), or open the command palette (`Ctrl+K` / `Cmd+K`) and run **Open documentation**.
- **From the CLI:** Run `forgeproxy docs` to open the index page, or `forgeproxy docs <page>` (for example `forgeproxy docs cli` or `forgeproxy docs proxy`) to jump straight to a chapter. Pass `--no-open` to print the installed path without launching a browser.
- **Navigation and search:** Press `/` or `S` inside the manual to search across all chapters, use the left and right arrow keys to move between chapters, and use the paintbrush icon in the top bar to switch between the Light and Dark Workstation themes.

## Manual Map

- [Getting Started](getting-started.md) — installation, first launch, local CA certificate setup, and browser configuration.
- [Projects & Configuration](projects.md) — `.forge` SQLite project files, `settings.json`, environment variables, and project overrides.
- **Workbench Tools:** [Dashboard](dashboard.md), [Target](target.md), [Proxy](proxy.md), [Intruder](intruder.md), [Repeater](repeater.md), [Interactor](interactor.md), [Sequencer](sequencer.md), [Decoder](decoder.md), [Comparer](comparer.md), [Logger](logger.md), [Organizer](organizer.md), and [Automation](automation.md).
- **Extending & Reference:** [Scripting (Rhai)](scripting.md), [CLI Reference](cli.md), [Keyboard Shortcuts](shortcuts.md), and [Troubleshooting](troubleshooting.md).
