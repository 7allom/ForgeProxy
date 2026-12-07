# Automation

## Recipe: Authenticated CI Scan with SARIF & Baseline Gating

Run a crawl + audit in CI, write a SARIF 2.1.0 report, suppress previously accepted findings from `baseline.sarif`, and fail the build (`exit 2`) only if new Medium or High issues appear:

```bash
export FORGEPROXY_LOGIN_PASSWORD="ci-test-password"

forgeproxy scan https://staging.example.test \
  --crawl --depth 4 --max-pages 500 \
  --profile Standard \
  --login-user qa@example.test \
  --login-url https://staging.example.test/login \
  --exclude /logout \
  --report results.sarif \
  --baseline baseline.sarif \
  --fail-on medium \
  --min-confidence firm \
  --project staging-scan.forge
```

- Exit code `0`: no new findings at or above `medium` / `firm`.
- Exit code `2`: one or more new findings matched the gate.
- Exit code `1`: invalid CLI arguments, login failure, or I/O error.

## Recipe: Crawling a JavaScript SPA with Headless Chromium (CDP)

For single-page applications whose links and API calls only exist after JavaScript runs, enable `--browser-crawl` and optionally provide a `--browser-login` JSON script (`BrowserLoginStep` array):

```json
[
  { "action": "navigate", "url": "https://spa.example.test/login" },
  { "action": "fill", "selector": "input[name='email']", "value": "qa@example.test" },
  { "action": "fill", "selector": "input[name='password']", "value": "test-pass" },
  { "action": "click", "selector": "button[type='submit']" },
  { "action": "wait_for_selector", "selector": "[data-ready='true']", "timeout_ms": 5000 },
  { "action": "wait_ms", "ms": 500 }
]
```

Run it against the SPA:

```bash
forgeproxy scan https://spa.example.test \
  --browser-crawl \
  --browser-login login-steps.json \
  --from-openapi openapi.json \
  --report spa-report.html
```

Supported `BrowserLoginStep` actions are `navigate` (`url`), `fill` (`selector`, `value`), `click` (`selector`), `wait_for_selector` (`selector`, optional `timeout_ms` defaulting to `5000`), and `wait_ms` (`ms`).

## Recipe: Multi-Identity Access-Control Testing

Check whether authenticated endpoints enforce authorization when replayed as another user or anonymously:

```bash
forgeproxy scan https://app.example.test \
  --crawl \
  --header "Authorization: Bearer ADMIN_TOKEN" \
  --compare-auth "Bearer REGULAR_USER_TOKEN" \
  --compare-anonymous \
  --report access-control.md
```

For full session lifecycle automation (cookie jar, login macros that refresh expired sessions mid-scan, and multiple named user identities), pass `--session-file session.json` using the `SessionManager` JSON format:

```json
{
  "cookie_jar": {},
  "macros": [],
  "rules": [],
  "identities": [],
  "vars": {}
}
```

## Scan Profiles & Check Categories

| Profile / Intensity | What Runs |
| --- | --- |
| **Quick Passive** (`--intensity passive`) | Header, cookie, content, secret, JWT, and DOM passive checks only — zero extra active probes. |
| **Standard** (`--intensity standard`) | Passive checks + balanced active checks across injection, routing, APIs, files, TLS, and optional Interactor OAST callbacks (`--interactor <url>`). |
| **Thorough Audit** (`--intensity thorough`) | Full active probe matrix across every discovered insertion point. |

## External Tools, Pipelines & Portable Bundles

Under **Settings > External Tools**, register shell-free programs using safe placeholder tokens:

| Token | Replaced With |
| --- | --- |
| `{url}` | Full target URL |
| `{host}` | Hostname (including port when present) |
| `{req_file}` | Path to a temporary file holding the raw HTTP request |
| `{res_file}` | Path to a temporary file holding the raw HTTP response |
| `{var:KEY}` | Custom value supplied via `--var KEY=VALUE` (never re-expanded in later passes) |

Export a pipeline (with all referenced programs bundled) and run it headlessly on another machine without importing it first:

```bash
# Export from your workstation
forgeproxy --export "Nightly Audit" --out nightly.json

# Run directly in CI without registering
forgeproxy --run-file nightly.json --target https://staging.example.test --var ENV=staging --report report.sarif --fail-on-findings
```
