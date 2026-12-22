# Interactor (OAST)

**Interactor** (`Ctrl+Shift+C`) generates unique callback hostnames and polls an Interactsh-compatible relay to inspect outbound DNS, HTTP, HTTPS, SMTP, and other out-of-band network requests triggered by an application.

ForgeProxy embeds a pure-Rust Interactsh client directly in the binary—no external client binary is required, and relay registration/polling traffic never pollutes **Proxy > HTTP history** or **Target > Site map**.

## Toolbar & Relay Setup

The top bar is organized into two rows:

1. **Payload & polling controls**:
   - **Copy to clipboard**: mints a new correlated payload (`<unique-id>.<server>`), copies it to the clipboard, and registers the session automatically if needed.
   - **Custom data**: optional tag (up to 16 characters, sanitized as a lowercase DNS label) prepended to the hostname and displayed in the **Label** column when an interaction arrives.
   - **Include server location**: includes the relay domain in copied values (uncheck to copy only the bare correlation identifier).
   - **Poll now**: fetches pending callbacks immediately.
   - **Auto-poll**: polls every `interactor_poll_secs` seconds while the Interactor tab is open (default `10 s`, configurable in **Settings > Tools > HTTP Client**).
   - **Clear**: clears the recorded interactions table.
2. **Relay & session controls**:
   - **Server**: relay hostname, URL, or comma-separated fallback list. Starts empty in a new project unless a default is saved in **Settings > Tools > HTTP Client**.
   - **Interactsh** menu:
     - **Auto-fallback (all public relays)** (`oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me`) or any individual public relay.
     - **Self-host interactsh-server…**: opens a setup dialog that generates a secret token, checks `PATH` for `interactsh-server`, provides copyable binary and Docker launch commands, and applies the domain and token via **Use in ForgeProxy**.
     - **New session (deregister & reconnect)**: deregisters the current session in the background and starts a fresh key pair while retaining up to 4,096 prior payload-to-label mappings.
   - **Token**: optional authentication token for private Interactsh servers (automatically handles both raw `Authorization` tokens and `Bearer` headers).
   - **Session badge**: displays `Not registered`, `Registering…`, or `Session <id> on <host>`.

## End-to-End Session Encryption

When talking to an Interactsh relay, ForgeProxy generates a 2048-bit RSA key pair in the background (`POST /register`), receives per-poll AES-256-CTR session keys sealed to its public key (`GET /poll`), decrypts interaction transcripts locally, and persists the session inside your `.forge` project file so you can reopen a project and continue polling active hostnames. Relays that do not support encrypted registration fall back to plain JSON polling automatically.

## Filtering, Sorting & Inspecting Callbacks

- **Filter bar**: click `All (N)` or any observed protocol pill (`DNS`, `HTTP`, `HTTPS`, `SMTP`, `SMTPS`, `LDAP`, `FTP`, `FTPS`, `SMB`) and narrow rows by payload, label, source IP, or comment.
- **Interactions table**: click any column header (`#`, `Time`, `Type`, `Payload`, `Label`, `Source IP`, `Comment`) to sort, and use `Up`/`Down` arrows to step through rows.
- **Detail pane**: selecting an HTTP or SMTP interaction opens a resizable bottom pane showing the raw **Request** (or **Transcript**), **Response**, and **Details** grid; DNS lookups display **Callback details** (`Query type`, `Client IP`, `Timestamp`, `Session ID`).
- **Context menu**: right-click any row for **Copy payload**, **Copy raw request**, **Send to Repeater**, **Send to Organizer**, **Send to Decoder**, registered **External Tools**, or **Remove**.

## Example: Debugging Outbound Webhook Delivery from `http://localhost:3000`

To inspect the exact headers and JSON body your local service sends when delivering a webhook:

1. Open **Interactor** (`Ctrl+Shift+C`), choose a relay from the **Interactsh** menu (or configure a local/self-hosted relay), enter `webhook-qa` in **Custom data**, and click **Copy to clipboard**.
2. In **Repeater**, send a test webhook registration or trigger request to `http://localhost:3000`:
   ```http
   POST /api/webhooks/test HTTP/1.1
   Host: localhost:3000
   Content-Type: application/json

   {"callback_url": "https://webhook-qa.<correlation-id>.oast.pro/events"}
   ```
3. Click **Poll now** (or enable **Auto-poll**) in **Interactor**, filter to `HTTPS`, and select the incoming row to verify the outbound `User-Agent`, signature headers, and JSON body delivered by `localhost:3000`.

### Automated OAST Checks in the CLI Scanner

Pass `--interactor` to [`forgeproxy scan`](cli.md#cli-scan) to enable out-of-band callback verification during automated audits:

```bash
forgeproxy scan http://localhost:3000 \
  --crawl \
  --interactor oast.pro,oast.live \
  --oast-settle-ms 2000 \
  --report findings.sarif
```
