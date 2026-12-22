# Settings Reference

Open **Settings** with `Ctrl+,` (`Cmd+,` on macOS), the gear icon on the top command bar, or **Open settings window** in the Command Palette (`Ctrl+K`).

## User Settings, Project Settings & Overrides

Every card in **Settings** displays its storage scope in the card header:

- **`User` badge**: saved globally in `settings.json` inside your configuration directory (debounced write every `1.5 s`, owner-only permissions) and shared by all projects.
- **`Project` badge**: saved inside the active `.forge` project file (TLS pass-through hosts, skipped extensions, default Intercept startup state, scan profiles & check toggles, scanner form login, login macros, session handling, and user identities).
- **`[ User | Project ]` toggle**: inherits from `settings.json` while set to **User**; flipping to **Project** stores a per-project override inside the `.forge` file without changing your global defaults. Headless CLI subcommands (`scan`, `intruder`, `repeat`, `proxy`, `sequence`, `discover`) honor these overrides automatically when `--project <file.forge>` is passed.

Use the sidebar **Search** field to jump directly to matching pages and highlight matching cards, or open **Manage settings** in the top-right header to load a saved JSON configuration file or save the active project.

## `settings.json` Keys, Defaults & Ranges

| Settings Page | Card (Scope) | JSON Key | Default (Range) | What It Controls |
| :--- | :--- | :--- | :--- | :--- |
| **Tools > Proxy** | Proxy listeners (`User`) | `proxy_host`, `proxy_port` | `"127.0.0.1"`, `"8080"` | Primary proxy listener bind address and port. |
| **Tools > Proxy** | Proxy listeners (`User`) | `proxy_invisible` | `false` | Invisible/transparent proxy mode on the primary listener. |
| **Tools > Proxy** | Proxy listeners (`User`) | `extra_listeners` | `[]` | Additional listeners (`bind`, `port`, `invisible`, `redirect_host`, `redirect_port`, `force_tls`). |
| **Tools > Proxy** | Proxy listeners (`User`) | `decrypt_https`, `ca_export_dir` | `true`, `""` | Enable HTTPS MITM TLS decryption; last directory used when exporting `ca.crt`. |
| **Tools > Proxy** | Connection timeouts (`User \| Project`) | `proxy_read_timeout_secs` | `120` (`5`–`3600` s) | Idle read timeout for proxied client and upstream sockets. |
| **Tools > Proxy** | Request interception rules (`User`) | `intercept_requests`, `intercept_responses` | `true`, `false` | Hold HTTP requests and/or responses when Intercept is enabled. |
| **Tools > Proxy** | Request interception rules (`User`) | `intercept_rules` | `true` | Skip holding requests matching **Skipped file extensions**. |
| **Tools > Proxy** | Request interception rules (`User`) | `intercept_response_skip_media` | `true` | Skip holding image, font, audio, video, and `octet-stream` responses. |
| **Tools > Proxy** | Request interception rules (`User`) | `intercept_ws_c2s`, `intercept_ws_s2c` | `false`, `false` | Hold WebSocket frames client -> server and server -> client. |
| **Tools > Proxy** | Request interception rules (`User`) | `fix_length` | `true` | Automatically recalculate `Content-Length` when forwarding edited messages. |
| **Tools > Proxy** | Browser (`User`) | `browser_binary`, `browser_profile_dir`, `browser_extra_args`, `browser_start_url` | auto, `""`, `""`, `"about:blank"` | Managed browser executable override, isolated profile path, extra CLI flags, and start URL. |
| **Tools > Scanner** | Scan profiles & checks (`Project` + `User` defaults) | `scan_intensity`, `scan_depth`, `scan_max_pages`, `scan_delay_ms` | `Standard`, `4` (`0`–`20`), `1500` (`1`–`100000`), `0` (`0`–`60000` ms) | Default audit intensity, crawl link depth, page cap, and inter-request pacing. |
| **Tools > HTTP Client** | Retries and backing off (`User`) | `pool_retries`, `pool_back_off`, `pool_max_backoff_secs` | `2` (`0`–`10`), `true`, `30` (`1`–`600` s) | Transient failure retries and exponential/`Retry-After` pause on HTTP `429` or `503`. |
| **Tools > HTTP Client** | Attack execution (`User`) | `int_concurrency`, `int_delay_ms`, `int_update_host`, `int_payload_encoding` | `10` (`1`–`50`), `0` (`0`–`60000` ms), `true`, `Auto` | Intruder worker count, inter-request delay, `Host` sync, and default position encoding. |
| **Tools > HTTP Client** | Connections (`User \| Project`) | `http_timeout_secs` | `15` (`1`–`120` s) | Per-request timeout for Repeater, Intruder, Scanner, Sequencer, and Discovery. |
| **Tools > HTTP Client** | Message modification (`User`) | `rep_unpack` | `true` | Automatically decompress `gzip` and `deflate` bodies in Repeater. |
| **Tools > HTTP Client** | Redirects (`User`) | `rep_follow` | `false` (`Never` / `Always`) | Follow up to 5 `3xx` redirects in Repeater by default. |
| **Tools > HTTP Client** | Live capture (`User`) | `sequencer_threads` | `5` (`1`–`20`) | Concurrent worker threads for Sequencer live token collection. |
| **Tools > HTTP Client** | Default relay server & Polling (`User`) | `interactor_default_server`, `interactor_poll_secs` | `""`, `10` (`2`–`300` s) | Default OAST relay address for new projects and Interactor **Auto-poll** interval. |
| **Network** | Upstream proxy (`User \| Project`) | `upstream_proxy` | disabled | Default and per-host HTTP CONNECT or SOCKS5 upstream proxy routing and credentials. |
| **Network** | Upstream TLS (`User \| Project`) | `protocol.verify_upstream_tls` | `true` | Require valid upstream server TLS certificates (disable for self-signed local/staging targets). |
| **Network** | HTTP/2 (`User`) | `protocol.enable_http2` | `true` | Negotiate `h2` over TLS ALPN on browser, upstream, and Repeater `Auto` connections. |
| **Network** | Client TLS certificates (`User \| Project`) | `client_certs` | `[]` | Per-host PEM certificate chain + private key rules for mutual TLS (mTLS). |
| **Authentication** | Platform authentication (`User \| Project`) | `platform_auth` | `[]` | Per-host/path `Basic`, `Bearer`, `API Key`, `Digest`, or `NTLMv2` authentication rules. |
| **Display** | Display scaling (`User`) | `zoom_factor` | `1.0` (`0.8x`–`1.5x`) | Global UI scale factor (`0.75`–`2.0` when hand-edited). |
| **Display** | Editor font size (`User`) | `editor_font_size` | `12.5` (`9.0`–`24.0` pt) | Monospace font size in HTTP, JSON, JWT, and Rhai editors. |
| **Display** | Default message view (`User`) | `default_message_view` | `Raw` | Initial view mode (`Raw`, `Pretty`, `Hex`, `GraphQL`) for untouched message panes. |
| **Display** | Theme (`User \| Project`) | `theme` | `DarkWorkstation` | Color theme (`DarkWorkstation` or `LightWorkstation`). |
| **Display** | Storage and limits (`User`) | `max_entries`, `pause_when_full`, `max_body_kib`, `display_limit_kib` | `50000` (`1k`–`500k`), `false`, `10240` (`64`–`102400` KiB), `256` (`32`–`4096` KiB) | History entry cap, FIFO eviction vs. pause-when-full, captured body cap, and UI layout prefix cap. |
| **Hotkeys** | Keyboard shortcuts (`User`) | `hotkeys` | `{}` | Action ID -> key chord overrides (for example `"open_docs": "F1"`). |
| *(Global collections)* | Managed in workspaces (`User`) | `external_tools`, `scripts`, `filter_presets` | `[]`, `[]`, `[]` | Registered external programs, Rhai scripts, and global search presets. |
