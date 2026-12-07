# ForgeProxy Manual

ForgeProxy is a single-binary, native cross-platform desktop and headless CLI intercepting proxy and web-testing workbench written in Rust. It captures, inspects, replays, and audits HTTP/1.1, HTTP/2, and WebSocket traffic while keeping captured message bodies disk-backed in SQLite `.forge` project files so runtime memory stays under 100 MB.

> **Responsible use:** Only test systems you own or have explicit written authorization to test.

## How This Manual Works

This manual is compiled and embedded directly into the `forgeproxy` executable. It opens locally over `file://` with zero network requests and no local web server:

- **Desktop GUI:** Press `F1`, choose **Help > Documentation** from the top-bar overflow menu (`...`), or press `Ctrl+K` (`Cmd+K` on macOS) and run **Open documentation**.
- **CLI:** Run `forgeproxy docs` to open this page, or `forgeproxy docs <slug>` (for example `forgeproxy docs proxy` or `forgeproxy docs cli`) to open a specific chapter directly. Pass `--no-open` to extract the site and print its path without launching a browser.
- **Navigating the manual:**
  - Press `/` or `S` to search across every chapter and section offline.
  - Press `←` or `→` to move to the previous or next chapter.
  - Click the paintbrush icon in the top bar to switch between **Light** (ForgeProxy Light Workstation) and **Navy** (ForgeProxy Dark Workstation), or any of the built-in book themes.
  - Press `?` for the manual's keyboard shortcut overlay.

## What's Inside

1. **Foundations:** [Getting Started](getting-started.md), [Projects & Configuration](projects.md), and [Message Editor & Inspector](editor-inspector.md).
2. **Workbench Tools:** [Dashboard](dashboard.md), [Target](target.md), [Proxy](proxy.md), [Intruder](intruder.md), [Repeater](repeater.md), [Interactor](interactor.md), [Sequencer](sequencer.md), [Decoder](decoder.md), [Comparer](comparer.md), [Logger](logger.md), [Organizer](organizer.md), and [Automation](automation.md).
3. **Extending & Reference:** [Scripting (Rhai)](scripting.md), [Settings Reference](settings.md), [CLI Reference](cli.md), [Keyboard Shortcuts](shortcuts.md), and [Troubleshooting](troubleshooting.md).
