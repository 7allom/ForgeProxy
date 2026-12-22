# ForgeProxy Manual

ForgeProxy is a native, cross-platform HTTP/1.1, HTTP/2, and WebSocket intercepting proxy and web security testing workbench written in Rust. It ships as a single binary providing both an interactive desktop interface and a headless command-line interface, backed by disk-resident SQLite `.forge` project files.

## Where to Start

| Goal | Go to |
| :--- | :--- |
| Capture browser traffic and install the root CA | [Quick Start & Architecture](getting-started.md) |
| Understand `.forge` project files and `settings.json` | [Projects, Storage & Configuration](projects.md) |
| Filter HTTP history and Site Map with FTS5 queries | [Traffic Search & Query Language](search.md) |
| Capture cookies, tokens, login macros, or sign in via browser | [Authentication & Sessions](authentication.md) |
| Run passive/active scans and triage findings | [Dashboard, Findings & Scanning](dashboard.md) |
| Intercept HTTP/WebSocket traffic or rewrite messages | [Proxy, History & WebSockets](proxy.md) |
| Map origins, define scope, and discover routes | [Target, Scope & Discovery](target.md) |
| Replay HTTP or WebSocket requests manually | [Repeater & WebSocket Replay](repeater.md) |
| Run parameter substitution matrices and indexed test vectors | [Intruder](intruder.md) |
| Detect blind out-of-band interactions (DNS/HTTP/SMTP) | [Interactor (OAST)](interactor.md) |
| Measure token randomness and entropy | [Sequencer](sequencer.md) |
| Encode, decode, hash, HMAC, or inspect JWTs | [Decoder & JWT Inspector](decoder.md) |
| Diff two requests or responses by words or bytes | [Comparer](comparer.md) |
| Bookmark and organize exchanges with notes | [Organizer](organizer.md) |
| Launch external CLI tools or open an interactive terminal | [External Tools & Terminal Handoff](automation.md) |
| Write sandboxed Rhai hooks, checks, filters, and generators | [Rhai Scripting](scripting.md) |
| Automate scans, fuzzing, proxying, and tools in CI | [Command-Line Interface](cli.md) |

## Desktop Workspace Layout

The desktop shell is organized into four areas:

- **Top command bar**: project switcher (`New`, `Open`, `Save`, `Save as`, `Load configuration file`), Command Palette trigger (`Ctrl+K` / `Cmd+K`), **Open browser** launcher, **Settings** gear (`Ctrl+,`), and the `...` overflow menu (Inspector toggle, Dark/Light theme, Documentation `F1`, Keyboard shortcuts, About, Exit).
- **Left navigation rail** (`Ctrl+B` to collapse/expand): 11 workspaces grouped into **Dashboard**, **Traffic** (`Proxy`, `Target`), **Testing** (`Repeater`, `Intruder`, `Interactor`, `Sequencer`), and **Tools** (`Decoder`, `Comparer`, `Organizer`, `Automation`).
- **Resizable bottom drawer** (`Ctrl+J` to toggle, `Esc` to close): three tabs—**Event log**, **Findings**, and **Runs** (global external tool output console)—accessible from any workspace.
- **Bottom status bar**: quick toggles for `Event log`, `Findings`, and `Runs`, live proxy listener state (`Listening :port` / `Intercepting :port` / `Listener off`), active `.forge` file path, status messages, and memory usage (on Linux).

## Offline Manual

This manual is compiled into the `forgeproxy` binary and requires no internet connection. Open it anytime with `F1`, via the `...` menu, via `?` help links in the UI, or from a terminal with `forgeproxy docs [page]`.
