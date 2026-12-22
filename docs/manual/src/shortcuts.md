# Keyboard Shortcuts

All global shortcuts can be customized under **Settings > Hotkeys** (persisted under `hotkeys` in `settings.json`). On macOS, `Ctrl` in the bindings below maps automatically to `Cmd` (`egui::Modifiers::COMMAND`).

## Workspace & Message Actions

| Action | Default Binding | Settings ID |
| :--- | :--- | :--- |
| Send to Repeater | `Ctrl+R` | `send_to_repeater` |
| Send to Intruder | `Ctrl+I` | `send_to_intruder` |
| Send to Organizer | `Ctrl+O` | `send_to_organizer` |
| Send request (Repeater) | `Ctrl+Space` | `send_request` |
| Toggle Proxy interception | `Ctrl+T` | `toggle_intercept` |
| Forward intercepted message *(or Find in message when nothing is held)* | `Ctrl+F` | `forward_held` |
| Drop intercepted message *(on Proxy > Intercept only)* | `Ctrl+D` | `drop_held` |
| Open command palette | `Ctrl+K` | `command_palette` |
| Toggle Inspector panel | `Ctrl+Shift+N` | `toggle_inspector` |
| Find in message | `Ctrl+Shift+F` | `find_in_message` |
| Save project | `Ctrl+S` | `save_project` |
| Open Settings | `Ctrl+Comma` | `open_settings` |
| Open documentation | `F1` | `open_docs` |
| Toggle navigation rail | `Ctrl+B` | `toggle_rail` |
| Toggle bottom drawer | `Ctrl+J` | `toggle_drawer` |
| Go to next tab | `Ctrl+Equals` | `next_tab` |
| Go to previous tab | `Ctrl+Minus` | `previous_tab` |

## Workspace Navigation

| Action | Default Binding | Settings ID |
| :--- | :--- | :--- |
| Switch to Dashboard | `Ctrl+Shift+D` | `go_dashboard` |
| Switch to Target | `Ctrl+Shift+T` | `go_target` |
| Switch to Proxy | `Ctrl+Shift+P` | `go_proxy` |
| Switch to Intruder | `Ctrl+Shift+I` | `go_intruder` |
| Switch to Repeater | `Ctrl+Shift+R` | `go_repeater` |
| Switch to Interactor | `Ctrl+Shift+C` | `go_interactor` |
| Switch to Sequencer | `Ctrl+Shift+S` | `go_sequencer` |
| Switch to Decoder | `Ctrl+Shift+E` | `go_decoder` |
| Switch to Comparer | `Ctrl+Shift+M` | `go_comparer` |
| Switch to Organizer | `Ctrl+Shift+O` | `go_organizer` |
| Switch to Automation | `Ctrl+Shift+A` | `go_automation` |

## Contextual & Table Navigation Keys

These built-in interactions work inside tables, editors, and popups without separate configuration:

- **`Up` / `Down` arrows**: step through rows in **Proxy > HTTP history**, **Target > Site map**, **Dashboard > Findings**, **Intruder > Results**, **Interactor**, **Organizer**, and autocomplete/Command Palette lists.
- **`Shift+click` / `Ctrl+click` (`Cmd+click`)**: select contiguous ranges or toggle individual rows in **Proxy > HTTP history**.
- **`Tab` / `Enter`**: accept the highlighted query-bar autocomplete suggestion (`Enter` runs the highlighted Command Palette item).
- **`Esc`**: dismisses open autocomplete popups, Command Palette, modals, the bottom drawer, or active table detail panes.
- **`Ctrl+F` (`Cmd+F`)** *(when hovering the Automation/Runs output console)*: opens the console line filter.

## Customizing Bindings & Guardrails

In **Settings > Hotkeys**:

- Click a shortcut row to capture a new key chord, or reset individual / all bindings back to defaults.
- **Reserved keys**: single non-function keys (without `Ctrl`/`Cmd` or `Alt`; `F1`–`F20` are allowed bare), plain text-editing chords (`Ctrl+C`, `Ctrl+X`, `Ctrl+V`, `Ctrl+Z`, `Ctrl+Y`, `Ctrl+A` — adding `Shift` or `Alt` unlocks them, e.g., `Ctrl+Shift+C`), and dialog navigation keys (`Backspace`, `Delete`, `Enter`, `Escape`, `Tab`, even with modifiers) are refused so text editors and forms always remain usable.
- **Conflict detection**: if two actions share the same binding, both rows are highlighted in **Settings > Hotkeys**. Hand-edited `settings.json` entries accept `Ctrl`/`Control`/`Cmd`/`Command`, `Alt`/`Option`, and `Shift`; invalid entries fall back cleanly to that action's default binding.

## Command Palette (`Ctrl+K`)

Press `Ctrl+K` (`Cmd+K` on macOS) or click `>_` in the top bar to fuzzy-search commands:

- With an empty query, the palette lists available actions grouped by category (**Intercept**, **Repeater**, **Send**, **Message**, **Project**, **Intruder**, **Comparer**, **Open**, **View**, **Scan**).
- Type to match sub-tab deep links (`Go to Dashboard > Findings`, `Go to Target > Scope`, `Go to Proxy > HTTP history`, `Go to Decoder > JWT Inspector`), Settings cards (`Proxy listener`, `Display & scaling`, `Hotkeys`), or quick actions (`Compare last two items`, `Auto-add § payload positions`, `Toggle Dark/Light theme`, `Open Runs panel`, `Audit captured traffic (passive)`).
