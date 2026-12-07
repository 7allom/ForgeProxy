# Intruder

Intruder runs parameterized HTTP request sweeps using lazy index math so multi-million-entry runs stay within ForgeProxy's memory budget.

## Recipe: Enumerate an Endpoint & Extract Values (CLI)

1. Save a raw HTTP request with `§` markers around the variable value(s) in `req.txt`:
   ```http
   GET /api/orders/§1000§ HTTP/1.1
   Host: app.example.test
   Cookie: session=test-token
   ```
2. Run a numeric sweep from `1000` to `1200`, keeping only `200` responses that differ from the baseline and extracting the `"email"` JSON field into its own column:
   ```bash
   forgeproxy intruder \
     --req req.txt \
     --target https://app.example.test \
     --numbers 1000:1200 \
     --threads 10 \
     --baseline --only-diff \
     --match-status 200 \
     --extract 'email="email":"([^"]+)"' \
     --project engagement.forge
   ```
3. To stream values from a file instead of a numeric range (without loading the file into RAM), replace `--numbers 1000:1200` with `--wordlist ids.txt`.
4. To test character combinations (for example 3-character lowercase codes with prefix `inv-`), use `--charset abcdef0123456789 --length 3 --prefix inv-`.

## Choosing a Parameter Substitution Matrix

| Mode | Sets | Example with positions `§p1§` & `§p2§` and sets `[a, b]` & `[1, 2]` |
| --- | --- | --- |
| **Sniper** | 1 | `(a, orig2)`, `(b, orig2)`, `(orig1, a)`, `(orig1, b)` |
| **Battering Ram** | 1 | `(a, a)`, `(b, b)` (`--battering-ram` in CLI) |
| **Pitchfork** | 1 per position | `(a, 1)`, `(b, 2)` |
| **Cluster Bomb** | 1 per position | `(a, 1)`, `(a, 2)`, `(b, 1)`, `(b, 2)` |

## Using Intruder in the Desktop GUI

1. Send any request from **Proxy**, **Target**, or **Repeater** to Intruder with `Ctrl+I` (`Cmd+I`).
2. Click **Auto-add §** (or run it from `Ctrl+K`) to wrap query, form, JSON, and cookie values automatically, or highlight a value and click **Add §**.
3. Pick a matrix mode and configure each input iteration set:
   - **File** (streamed line-by-line via the native file dialog)
   - **Simple list** (inline values)
   - **Numbers** (`from:to:step:pad`, optional prefix)
   - **Charset** (character set + `min..=max` length)
   - **Rhai Input Generator** (calls `fn item_at(index)` lazily; see [Scripting (Rhai)](scripting.md#input-generators))
4. Add **Grep match** substrings/`re:<regex>` rules, **Grep extract** capture groups, and toggle **Compare baseline** to highlight anomalous responses.
5. Click **Start** to run, inspect any result row's full request/response, and export the results table as CSV or save the setup as an `AttackConfig` JSON file.

## Saved `--attack-config` JSON Schema

The GUI's **Save config** button and CLI's `--attack-config <path>` flag share this exact JSON structure (`AttackConfig`):

```json
{
  "version": 1,
  "target": "https://app.example.test",
  "template": "GET /api/items/§1234§ HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
  "attack_type": "Sniper",
  "update_host": true,
  "payload_encoding": "Auto",
  "sets": [],
  "grep_match": [],
  "grep_extract": [],
  "compare_baseline": true
}
```

By default, ForgeProxy percent-encodes characters that would break parameter boundaries (spaces, `&`, `=`). Pass `--raw-payloads` in the CLI (or switch encoding to Raw in the GUI) to substitute bytes verbatim.
