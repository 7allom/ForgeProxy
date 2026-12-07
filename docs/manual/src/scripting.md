# Scripting (Rhai)

ForgeProxy embeds a sandboxed **Rhai** engine (`forgeproxy-script`) under **Automation > Scripts**. Scripts execute in-process with bounded operation counts, call-depth limits, and string-size caps — no external interpreter required.

## Exact Map Fields Passed to Each Script Kind

Every script kind receives a Rhai map with specific fields populated directly by ForgeProxy:

### 1. Traffic Hook (`HOOK`)
- **`fn on_request(req)`** — return the updated `req` map (`headers` and `body` changes are applied to the live request):
  - `req.url`, `req.method`, `req.path`, `req.headers`, `req.body`
- **`fn on_response(resp)`** — return the updated `resp` map (`headers` and `body` changes are applied to the live response):
  - `resp.url`, `resp.status`, `resp.headers`, `resp.body`

```rhai
fn on_request(req) {
    req.headers = header_set(req.headers, "X-ForgeProxy-Trace", "1");
    req
}

fn on_response(resp) {
    if !resp.status.starts_with("2") {
        log(`Non-2xx response (${resp.status}) for ${resp.url}`);
    }
    resp
}
```

### 2. Passive Check (`PASSIVE`)
- **`fn check_passive(exchange)`** — inspect a captured exchange and call `report(...)`:
  - `exchange.host`, `exchange.path`, `exchange.url`, `exchange.secure` (`bool`), `exchange.headers`, `exchange.body`

```rhai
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

### 3. Active Check (`ACTIVE`)
- **`fn check_active(target)`** — requires **Send network requests** enabled in the script's permissions; `send_request` automatically blocks out-of-scope URLs:
  - `target.url`, `target.host`, `target.path`
  - `send_request(method, url, headers_text, body)` returns a map with `ok` (`bool`), `status` (`i64`), `headers`, `body`, and `error`.

```rhai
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

### 4. Traffic Filter (`FILTER`) {#traffic-filters}
- **`fn matches(row)`** — return `true` to display the row in **Proxy > HTTP history** / **Logger**, `false` to hide it:
  - `row.id` (`i64`), `row.method`, `row.host`, `row.path`, `row.url`, `row.status`, `row.status_code` (`i64`), `row.length` (`i64`), `row.mime`, `row.protocol`, `row.tool`, `row.comment` (alias `row.note`), `row.in_scope` (`bool`).

```rhai
fn matches(row) {
    row.in_scope && row.path.starts_with("/api/") && row.status_code >= 400
}
```

### 5. Input Generator (`INPUT`) {#input-generators}
- **`fn item_at(index)`** (0-based `i64` index, evaluated lazily by Intruder) or **`fn generate(count)`** (returns an array):

```rhai
fn item_at(index) {
    let n = (index + 1).to_string();
    while n.len() < 4 {
        n = "0" + n;
    }
    "vec-" + n
}
```

## Built-in Helper Reference

| Function | Signature / Behavior |
| --- | --- |
| `log(msg)` | Appends `msg` to the script output log. |
| `url_encode(s)` / `url_decode(s)` | Percent-encodes or decodes `s`. |
| `base64_encode(s)` / `base64_decode(s)` | Standard Base64 encode/decode. |
| `hex_encode(s)` / `hex_decode(s)` | Lowercase hex encode/decode. |
| `sha256(s)` / `md5(s)` | Cryptographic digest as lowercase hex. |
| `header_get(headers, name)` | Case-insensitive header value lookup. |
| `header_set(headers, name, value)` | Replaces or appends `name: value`. |
| `header_remove(headers, name)` | Removes all headers matching `name`. |
| `regex_match(pattern, text)` | Returns `true` if `pattern` matches `text`. |
| `json_parse(text)` | Parses JSON into a Rhai map or array. |
| `report(name, severity, confidence, detail)` | Records a finding (`severity`: `High`/`Medium`/`Low`/`Info`; `confidence`: `Certain`/`Firm`/`Tentative`). |
| `send_request(method, url, headers, body)` | Sends an in-scope HTTP request (Active checks with `send_requests` enabled). |
