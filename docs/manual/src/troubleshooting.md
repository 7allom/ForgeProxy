# Troubleshooting

## TLS / Certificate Errors in the Browser

- **Symptom:** The browser displays an untrusted certificate warning when visiting HTTPS sites through ForgeProxy.
- **Fix:**
  1. Prefer the built-in isolated browser (**Open browser**), which automatically pins ForgeProxy's root CA without altering your system trust store.
  2. For a manual browser profile, download `ca.crt` from `http://forgeproxy/` (while proxied) or export it from **Settings > Tools > Proxy** and import it as a trusted certificate authority.
  3. If you regenerated the local CA, remove the old certificate from your browser trust store and import the new `ca.crt`.
  4. For pinned hosts that reject MITM certificates, add the hostname to **TLS Pass-Through** in **Settings > Tools > Proxy**.

## Proxy Port Already in Use

- **Symptom:** ForgeProxy reports that `127.0.0.1:8080` cannot be bound on startup.
- **Fix:**
  - Start ForgeProxy on a different port with `forgeproxy --port 8081` (or change the saved port under **Settings > Tools > Proxy**).
  - Check whether another proxy or local development server is already listening on port `8080`.

## No Browser Available (Headless / SSH)

- **Symptom:** Running `forgeproxy docs` or pressing `F1` cannot launch a graphical browser.
- **Fix:**
  - `forgeproxy docs` always prints `Manual: <path>` to stdout and exits `0` even if no browser can be launched.
  - Pass `--no-open` to extract the manual without attempting to launch a browser, or pass `--dir <path>` to install it into a custom directory.
  - In the desktop GUI, a warning toast displays the exact local `index.html` path so you can open it manually.

## Configuration, Data & Project Locations

| Platform | Settings & CA (`settings.json`, `ca.crt`, `ca.key`) | Application Data (browser profiles, offline manual) |
| --- | --- | --- |
| **Linux** | `$XDG_CONFIG_HOME/forgeproxy` (`~/.config/forgeproxy`) | `$XDG_DATA_HOME/forgeproxy` (`~/.local/share/forgeproxy`) |
| **macOS** | `~/Library/Application Support/ForgeProxy` | `~/Library/Application Support/ForgeProxy` |
| **Windows** | `%APPDATA%\ForgeProxy` | `%LOCALAPPDATA%\ForgeProxy` |

If the application data directory is not writable, the offline manual automatically falls back to `<temp_dir>/forgeproxy/manual/`.
