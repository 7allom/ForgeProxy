# Rhai Scripting

ForgeProxy embeds an in-process, sandboxed **Rhai** scripting engine under **Automation > Scripts** (`Ctrl+Shift+A`, then **Scripts**). Scripts require no external runtime and have no filesystem, environment variable, or OS process access.

## Managing, Testing & Sharing Scripts

- **Creating & loading examples**: click **+ New script** for a blank skeleton or **Examples** (and **Load example** inside the editor) to start from any of the 15 built-in templates (3 per script kind).
- **Import & Export (`.rhai`)**:
  - **Export .rhai…** saves the selected script with `// @kind <kind>` and `// @permissions <flags>` metadata comments.
  - **Import .rhai…** loads a `.rhai` file as **disabled** with read-only permissions (`Read traffic` only)—elevated `@permissions` in imported files are never auto-granted until you review the code and check them yourself.
- **Permissions & scope**:
  - **In scope only**: restricts hooks, checks, and filters to URLs matching **Target > Scope**.
  - **Least-privilege checkboxes**: `Read traffic`, `Modify traffic` (required for `TrafficHook` mutations), `Report findings` (required for `report*` calls), and `Send network requests` (required for `ActiveCheck` `send_request`, off by default).
- **Dry-run testing**: pick a synthetic sample or any recent exchange from **Test against recent exchange…** and click **Compile & Test** to verify syntax and inspect `log(...)` lines, emitted findings, or generated preview items inline before enabling the script.

## Sandbox Limits

Every script invocation runs under hard engine caps:

- **CPU & time**: `50,000` operations and a `500 ms` wall-clock VM deadline per call (paused while awaiting `send_request` network I/O).
- **Memory & depth**: `16` call levels, `64` / `32` expression depths, `256 KiB` maximum string size, `4,096` array elements, and `512` map entries.
- **Output caps**: up to `16` outbound `send_request` calls per `ActiveCheck` target, `32` findings per invocation, and `64` log lines (`512` chars each).

## Script Kinds & Input Contracts

### 1. Traffic hook (`HOOK`)

Runs on live proxied traffic (when **Enabled** and **Modify traffic** are checked). Return the modified map to update the message in flight:

- **`fn on_request(req)`**: `req.url`, `req.method`, `req.path`, `req.headers`, `req.body`
- **`fn on_response(resp)`**: `resp.url`, `resp.status`, `resp.headers`, `resp.body`

```rhai
// Attach a body SHA-256 header on local API writes and log error statuses.
fn on_request(req) {
    req.headers = header_remove(req.headers, "If-None-Match");
    if req.method == "POST" || req.method == "PUT" {
        req.headers = header_set(req.headers, "X-Body-SHA256", sha256(req.body));
    }
    req
}

fn on_response(resp) {
    if !resp.status.starts_with("2") {
        log(`Non-2xx (${resp.status}) from ${resp.url}`);
    }
    resp
}
```

### 2. Passive check (`PASSIVE`)

Runs during live passive capture and **Passive audit** (requires **Report findings**):

- **`fn check_passive(exchange)`**: `exchange.host`, `exchange.path`, `exchange.url`, `exchange.secure` (`bool`), `exchange.headers`, `exchange.body`

```rhai
fn check_passive(exchange) {
    if exchange.path.starts_with("/api/") {
        let cc = header_get(exchange.headers, "Cache-Control").to_lower();
        if !cc.contains("no-store") {
            report_cwe(
                524,
                "API response missing Cache-Control: no-store",
                "Low",
                "Firm",
                `GET ${exchange.url} returned Cache-Control: "${cc}"`
            );
        }
    }
}
```

### 3. Active check (`ACTIVE`)

Runs during active scans against in-scope URLs (requires **Report findings** and **Send network requests**):

- **`fn check_active(target)`**: `target.url`, `target.host`, `target.path`
- `send_request(method, url, headers_text, body)` blocks out-of-scope URLs and returns `#{ ok, status, headers, body, error }`.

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

### 4. Traffic filter (`FILTER`) {#traffic-filters}

Selectable from the **Proxy > HTTP history** filter popover. Return `true` to keep a row, `false` to hide it:

- **`fn matches(row) -> bool`**: `row.id` (`i64`), `row.tool`, `row.method`, `row.host`, `row.path`, `row.url`, `row.status`, `row.status_code` (`i64`), `row.length` (`i64`), `row.mime`, `row.protocol`, `row.comment` (alias `row.note`), `row.in_scope` (`bool`)

```rhai
// Show only failed /api/ requests on localhost:3000 or other in-scope origins.
fn matches(row) {
    row.in_scope && row.path.starts_with("/api/") && row.status_code >= 400
}
```

### 5. Input generator (`INPUT`) {#input-generators}

Selectable as a **Script** input source in [Intruder](intruder.md) (and Discovery):

- **`fn item_at(index) -> string`** (0-based `i64` index, evaluated lazily on demand) or **`fn generate(count) -> array`**

```rhai
// Generate Base64-encoded JSON pagination cursors (`{"page":1}`, `{"page":2}`, ...) lazily.
fn item_at(index) {
    let page = index + 1;
    base64_encode(`{"page":${page},"limit":20}`)
}
```

## Built-in Helper Functions

| Function | Behavior |
| :--- | :--- |
| `log(msg)` | Appends `msg` to the script diagnostic log (`print` and `debug` route here too). |
| `url_encode(s)` / `url_decode(s)` | Percent-encodes or decodes `s`. |
| `base64_encode(s)` / `base64_decode(s)` | Standard Base64 encode or decode. |
| `hex_encode(s)` / `hex_decode(s)` | Lowercase hexadecimal encode or decode. |
| `sha256(s)` / `md5(s)` | Lowercase hex digest of `s`. |
| `hmac_sha256(key, data)` | Lowercase hex RFC 2104 HMAC-SHA256 digest. |
| `header_get(headers, name)` | Case-insensitive header lookup from a newline-delimited header block. |
| `header_set(headers, name, value)` | Replaces or appends `name: value` (stripping CR/LF). |
| `header_remove(headers, name)` | Removes all header lines matching `name`. |
| `regex_match(pattern, text)` | Returns `true` when `pattern` matches `text`. |
| `regex_replace(pattern, text, replacement)` | Replaces all regex matches in `text`. |
| `json_parse(text)` / `json_stringify(val)` | Converts between JSON strings and Rhai maps/arrays (`()` on invalid JSON). |
| `report(name, severity, confidence, detail)` | Emits a finding (`Critical`/`High`/`Medium`/`Low`/`Info`; `Certain`/`Firm`/`Tentative`). |
| `report_cwe(cwe, name, severity, confidence, detail)` | Emits a finding tagged with a numeric MITRE CWE ID. |
| `report_finding(map)` | Emits a structured finding map (`name`, `severity`, `confidence`, `cwe`, `detail`, `remediation`, `scheme`, `host`, `method`, `path`, `request`, `response`, `point`, `payload`). |
| `send_request(method, url, headers, body)` | Sends up to 16 in-scope HTTP requests per `ActiveCheck` target. |
