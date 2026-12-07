# Interactor

The **Interactor** tab manages out-of-band (OAST) interaction relays for verifying blind server-side callbacks over DNS, HTTP, HTTPS, and SMTP.

## Relay Registration & Polling

1. Configure your relay server URL (and optional authorization token) under **Settings > Tools > Interactor** or directly in the Interactor toolbar.
2. Click **Register** (or generate a unique correlation host) to obtain a unique subdomain bound to your session key.
3. Embed the generated correlation hostname in test inputs (for example via [Repeater](repeater.md), [Intruder](intruder.md), or the [Scanner](automation.md)).
4. Poll manually or enable **Auto-poll** to retrieve incoming DNS, HTTP, and other callbacks from the relay.

## Inspecting & Forwarding Callbacks

- Filter interactions by protocol pill (`DNS`, `HTTP`, `HTTPS`, etc.) or free-text search.
- Select any row to inspect its full timestamp, remote address, correlation payload, and captured raw request/response transcript.
- Right-click any interaction to forward the captured transcript to [Repeater](repeater.md), [Organizer](organizer.md), or [Decoder](decoder.md), or remove individual rows.
- Relay polling traffic is kept separate from your project's captured application HTTP history.
