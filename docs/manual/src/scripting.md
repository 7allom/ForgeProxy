# Scripting (Rhai)

ForgeProxy embeds the sandboxed **Rhai** scripting engine (`forgeproxy-script`) under **Automation > Scripts**. Scripts run in-process with zero external runtimes, strict execution budgets, and per-script least-privilege permissions.

## Script Kinds & Entry Points

| Kind | Badge | Entry Point | Default Permissions |
| --- | --- | --- | --- |
| **Traffic hook** | `HOOK` | `fn on_request(req)` / `fn on_response(resp)` | `read_traffic`, `modify_traffic` |
| **Passive check** | `PASSIVE` | `fn check_passive(exchange)` | `read_traffic`, `report_findings` |
| **Active check** | `ACTIVE` | `fn check_active(target)` | `read_traffic`, `report_findings` (`send_requests` opt-in) |
| **Traffic filter** | `FILTER` | `fn matches(row)` | `read_traffic` |
| **Input generator** | `INPUT` | `fn item_at(index)` / `fn generate(count)` | None required |

## Sandbox Limits & Permissions

Every script execution is bounded by Rhai operation limits, call-depth limits, and string-size caps so a runaway loop cannot freeze the proxy or UI. Each script independently declares four capability checkboxes:

- **Read traffic (`read_traffic`):** Inspect request/response headers, status, path, and body.
- **Modify traffic (`modify_traffic`):** Return mutated headers or bodies from `TrafficHook` scripts.
- **Report findings (`report_findings`):** Call `report(...)` from `PassiveCheck` and `ActiveCheck` scripts.
- **Send network requests (`send_requests`):** Call `send_request(...)` from `ActiveCheck` scripts.

## Built-in Helper API

Every script has access to these built-in functions:

| Function | Description |
| --- | --- |
| `log(msg)` | Write a line to the script's output log. |
| `url_encode(s)` / `url_decode(s)` | Percent-encode or decode a string. |
| `base64_encode(s)` / `base64_decode(s)` | Standard Base64 encode/decode. |
| `hex_encode(s)` / `hex_decode(s)` | Lowercase hexadecimal encode/decode. |
| `sha256(s)` / `md5(s)` | Cryptographic digest as lowercase hex. |
| `header_get(headers, name)` | Case-insensitive header lookup from a `Header: Value\r\n` block. |
| `header_set(headers, name, value)` | Replace or append a header in a headers block. |
| `header_remove(headers, name)` | Remove all occurrences of a header from a headers block. |
| `regex_match(pattern, text)` | Returns `true` if `pattern` matches `text`. |
| `json_parse(text)` | Parses a JSON string into a Rhai map/array. |
| `report(name, severity, confidence, detail)` | *(Checks only)* Record a finding in the project issue store. |
| `send_request(method, url, headers_text, body)` | *(Active checks with `send_requests`)* Send a live HTTP request; returns a map with `ok`, `status`, `headers`, `body`. |

## Examples

### Traffic Hook

```rhai
// Return the updated request map with modified `headers` or `body`.
fn on_request(req) {
    req.headers = header_set(req.headers, "X-ForgeProxy-Trace", "1");
    req
}

// Optional response hook: inspect or modify `headers` and `body`.
fn on_response(resp) {
    if !resp.status.starts_with("2") {
        log(`Non-2xx response (${resp.status}) for ${resp.url}`);
    }
    resp
}
```

### Passive Check

```rhai
// Inspect `exchange.host`, `exchange.path`, `exchange.url`, `exchange.headers`, `exchange.body`.
fn check_passive(exchange) {
    if exchange.path.starts_with("/api/") {
        let cc = header_get(exchange.headers, "Cache-Control").to_lower();
        if !cc.contains("no-store") {
            report(
                "API response without Cache-Control: no-store",
                "Low",
                "Firm",
                `Response for ${exchange.path} had Cache-Control: "${cc}"`
            );
        }
    }
}
```

### Active Check

```rhai
// Enable the "Send network requests" permission before running live active probes.
fn check_active(target) {
    let resp = send_request("OPTIONS", target.url, "", "");
    if resp.ok {
        let allow = header_get(resp.headers, "Allow");
        if allow.len() > 0 {
            report(
                "HTTP methods advertised via OPTIONS",
                "Info",
                "Certain",
                `OPTIONS ${target.url} returned Allow: ${allow}`
            );
        }
    }
}
```

### Traffic Filter {#traffic-filters}

```rhai
// Return true to keep `row` in HTTP History / Logger, false to hide it.
fn matches(row) {
    row.path.starts_with("/api/") && row.mime.to_lower().contains("json")
}
```

### Input Generator {#input-generators}

```rhai
// Called lazily for each index 0..count so large input iteration sets use minimal RAM.
fn item_at(index) {
    let n = (index + 1).to_string();
    while n.len() < 4 {
        n = "0" + n;
    }
    "vec-" + n
}
```
