# Scripting (Rhai)

ForgeProxy embeds the sandboxed **Rhai** scripting engine (`forgeproxy-script`) so you can extend traffic processing, scanning, filtering, and input generation without external runtimes or plugins.

## Script Kinds & Entry Points

Create and manage scripts under **Automation > Scripts**. Each script declares one of five kinds:

| Kind | Badge | Entry Point | Purpose |
| --- | --- | --- | --- |
| **Traffic hook** | `HOOK` | `fn on_request(req)` / `fn on_response(resp)` | Inspect or rewrite live proxied requests and responses. |
| **Passive check** | `PASSIVE` | `fn check_passive(exchange)` | Analyze captured exchanges and emit custom findings. |
| **Active check** | `ACTIVE` | `fn check_active(target)` | Send targeted follow-up probes and report findings. |
| **Traffic filter** | `FILTER` | `fn matches(row)` | Return `true`/`false` to filter rows in HTTP history. |
| **Input generator** | `INPUT` | `fn item_at(index)` / `fn generate(count)` | Produce indexed test vectors lazily for Intruder. |

## Least-Privilege Permissions

Every script runs inside a bounded Rhai sandbox (operation limits, call-depth limits, and string-size caps) with explicit per-script capability flags:

- `read_traffic`: read request/response metadata and bodies.
- `modify_traffic`: mutate headers or bodies in `TrafficHook` scripts.
- `report_findings`: call `report(...)` in `PassiveCheck` and `ActiveCheck` scripts.
- `send_requests`: call `send_request(...)` in `ActiveCheck` scripts.

## Built-in Helper Functions

All script kinds have access to the following helpers registered by `forgeproxy-script`:

- **Logging:** `log(msg)` — appends a message to the script execution log.
- **Encoding & decoding:** `url_encode(s)`, `url_decode(s)`, `base64_encode(s)`, `base64_decode(s)`, `hex_encode(s)`, `hex_decode(s)`.
- **Hashing:** `sha256(s)`, `md5(s)`.
- **Headers:** `header_get(headers, name)`, `header_set(headers, name, value)`, `header_remove(headers, name)`.
- **Parsing & matching:** `regex_match(pattern, text)`, `json_parse(text)`.

### Check-Specific Functions

- **Passive & Active checks:** `report(name, severity, confidence, detail)` (and the 5-argument overload with custom remediation/evidence) records a finding into the project issue store.
- **Active checks:** `send_request(method, url, headers_text, body)` sends an HTTP request through ForgeProxy's network stack and returns a response map (`status`, `headers`, `body`).

## Input Generators {#input-generators}

An `InputGenerator` script can implement either:

- `fn item_at(index)` — returns the string value at 0-based `index` (evaluated lazily on demand).
- `fn generate(count)` — returns an array of up to `count` strings.

```rhai
// Example InputGenerator: indexed test vector with prefix
fn item_at(index) {
    "test-" + (1000 + index)
}
```
