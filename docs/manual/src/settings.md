# Settings Reference

Open **Settings** with `Ctrl+,` (`Cmd+,` on macOS) or the gear icon on the top bar. Settings are persisted to `settings.json` in your configuration directory (with a `1500 ms` save debounce) and can be overridden per `.forge` project file.

## `settings.json` Keys & Defaults

The table below maps Settings UI pages to the exact JSON keys stored in `settings.json`:

| Page | Key | Default | What It Controls |
| --- | --- | --- | --- |
| **Proxy** | `proxy_host`, `proxy_port` | `"127.0.0.1"`, `"8080"` | Primary listener bind address and port. |
| **Proxy** | `proxy_invisible` | `false` | Invisible-proxy mode for non-proxy-aware clients. |
| **Proxy** | `extra_listeners` | `[]` | Additional bind/port listeners. |
| **Proxy** | `decrypt_https` | `true` | Perform MITM TLS interception (false tunnels all HTTPS). |
| **Proxy** | `intercept_requests` / `intercept_responses` | `true` / `false` | Which HTTP directions pause when Intercept is on. |
| **Proxy** | `intercept_response_skip_media` | `true` | Skip holding image/font/media responses. |
| **Proxy** | `intercept_ws_c2s` / `intercept_ws_s2c` | `false` / `false` | Hold WebSocket frames client→server / server→client. |
| **Proxy** | `fix_length` | `true` | Automatically recalculate `Content-Length` after edits. |
| **Network > Connections** | `http_timeout_secs` | `15` | Per-request upstream HTTP timeout (seconds). |
| **Network > Connections** | `proxy_read_timeout_secs` | `120` | Idle socket read timeout for proxied connections (seconds). |
| **Network > Connections** | `upstream_proxy` | disabled | HTTP CONNECT or SOCKS5 upstream proxy host, port, and auth. |
| **Network > Connections** | `pool_retries` | `2` | Retries after transient network failures. |
| **Network > Connections** | `pool_back_off`, `pool_max_backoff_secs` | `true` | Automatic pause/retry when targets answer `429` or `503`. |
| **Network > TLS** | `client_certs` | `[]` | Per-host mTLS client certificates. |
| **Authentication** | `platform_auth` | `[]` | Per-host HTTP Basic, Bearer, Digest, or NTLMv2 auth rules. |
| **Scanner** | `scan_delay_ms` | `0` | Minimum delay between scanner requests (ms). |
| **Intruder** | `int_concurrency`, `int_delay_ms` | `10`, `0` | Worker thread count and inter-request delay (ms). |
| **Intruder** | `int_update_host`, `int_payload_encoding` | `true`, `Auto` | Sync `Host` header to target; auto-encode delimiter bytes. |
| **Repeater** | `rep_follow`, `rep_unpack` | `false`, `true` | Follow `3xx` redirects; unpack gzip/deflate/br/zstd bodies. |
| **Sequencer** | `sequencer_threads` | `4` | Live token-collection concurrency. |
| **Interactor** | `interactor_default_server`, `interactor_poll_secs` | `""`, `10` | Default OAST relay URL and auto-poll interval (seconds). |
| **Display** | `theme`, `zoom_factor`, `editor_font_size` | `DarkWorkstation`, `1.0` | Workstation theme, UI scale, and monospace editor size. |
| **Hotkeys** | `hotkeys` | `{}` | Map of action ID (e.g. `"open_docs"`) to key chord override. |

## Project Overrides

Any project-scoped card in **Settings** can be overridden for the currently open `.forge` file without changing your global `settings.json`. Overrides are automatically honored when you pass `--project <file>` to headless CLI subcommands (`scan`, `intruder`, `repeat`, `proxy`, `discover`).
