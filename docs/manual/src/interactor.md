# Interactor (Interactsh OAST)

ForgeProxy ships with a **native, pure-Rust Interactsh client** built directly into the binary — no external `interactsh-client` executable or separate runtime is required.

## Why the Native Interactsh Integration Stands Out

- **Full Interactsh protocol built in:** Handles session registration (`POST /register`), polling (`GET /poll`), and clean deregistration (`POST /deregister`) directly inside ForgeProxy.
- **End-to-end encrypted callbacks:** Each session generates an ephemeral RSA key pair and registers its public key with the relay. Incoming callbacks are sealed by the relay with a per-poll AES-256-CTR key and decrypted locally in ForgeProxy.
- **Built-in public relay fallback & self-hosted support:** Works out of the box with comma-separated fallback relays (`oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me`) or your own private Interactsh server with an authorization token.
- **Clean traffic separation:** Relay registration and polling requests never pollute your project's **Proxy > HTTP history** or **Target > Site map**.

## Recipe: Catch Blind Callbacks in the Desktop GUI

1. Open the **Interactor** tab (`Ctrl+Shift+C` / `Cmd+Shift+C`).
2. Leave the default public fallback list (`oast.pro,oast.live,...`) or enter your own self-hosted Interactsh server URL (and token, if required). You can save defaults under **Settings > Interactor** (`interactor_default_server` and `interactor_poll_secs`, default `10 s`).
3. Click **Register** (or generate a correlation payload) to mint a unique subdomain bound to your active session.
4. Paste that hostname into any test request in **Repeater**, **Intruder**, or **Proxy > Intercept** (for example in a webhook URL, `Host`/`Referer` header, or callback parameter).
5. Click **Poll** or enable **Auto-poll** to pull incoming **DNS**, **HTTP**, **HTTPS**, and **SMTP** interactions in real time.
6. Use the protocol filter pills (`DNS`, `HTTP`, `HTTPS`, `SMTP`) or search box to narrow results, and click any row to inspect the full timestamp, client IP, correlation payload, and raw request/response transcript.
7. Right-click any interaction to forward its transcript directly to [Repeater](repeater.md), [Organizer](organizer.md), or [Decoder](decoder.md).

## Recipe: Automated Blind OAST Checks in the CLI Scanner

`forgeproxy scan` integrates directly with Interactsh to confirm blind server-side callbacks automatically:

```bash
# Public Interactsh relay (falls back automatically if comma-separated)
forgeproxy scan https://staging.example.test \
  --crawl \
  --interactor oast.pro,oast.live \
  --oast-settle-ms 2500 \
  --report oast-findings.sarif \
  --fail-on-findings

# Self-hosted Interactsh server requiring an authorization token
forgeproxy scan https://staging.example.test \
  --interactor https://oast.internal.example.test \
  --interactor-token "$INTERACTSH_TOKEN"
```

During the scan, ForgeProxy registers a fresh encrypted Interactsh session, injects unique correlated hostnames into out-of-band probes, waits `--oast-settle-ms` milliseconds (default `2000`), polls the relay, attaches any confirmed callback evidence to the resulting findings, and deregisters the session when finished.
