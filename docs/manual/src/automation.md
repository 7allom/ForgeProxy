# Automation

The **Automation** tab brings together ForgeProxy's crawler, active/passive scanner, session management, external tool pipelines, and sandboxed Rhai scripts.

## Crawler & Scanner

- **HTTP & Browser Crawling:** Crawl same-site links over HTTP (configurable `--depth` and `--max-pages`), or enable **Browser Crawl** to drive headless Chromium over CDP for JavaScript-rendered single-page applications, capturing XHR/fetch traffic and inspecting runtime DOM sinks.
- **Scan Profiles & Intensity:** Choose built-in profiles (**Standard**, **Quick Passive**, **Thorough Audit**) or project profiles, and tune probe intensity (`passive`, `light`, `standard`, `thorough`).
- **Passive & Active Checks:** Passive checks inspect headers, cookies, response bodies, secrets, and DOM patterns without sending extra traffic. Active checks probe insertion points for injection, routing, API, file-handling, TLS, and out-of-band callback issues.
- **Findings & CWE Mapping:** Every issue definition carries structured CWE identifiers, CVSS 3.1 vectors, OWASP Top 10 and ASVS references, confidence levels, and request/response evidence.

## Sessions & Authentication

- **Form & Browser Login:** Authenticate with `--login-user` / `--login-password` (or `FORGEPROXY_LOGIN_PASSWORD` / `--login-password-file`), an explicit `--login-url`, or a recorded CDP `--browser-login` step sequence.
- **Session Manager:** Maintain a cookie jar, login macros, and session-validity rules that automatically refresh expired sessions mid-scan or mid-replay.
- **Multi-Identity Access Checks:** Replay authenticated endpoints with a secondary cookie (`--compare-cookie`), secondary authorization header (`--compare-auth`), or stripped credentials (`--compare-anonymous`) to surface horizontal, vertical, or missing authorization defects.

## External Tools & Pipelines

- Register shell-free external programs with argument templates (`{url}`, `{req_file}`, `{res_file}`, `{var:KEY}`).
- Chain registered programs into reusable multi-step **Pipelines** with configurable failure policies.
- Export and import portable bundles (`--export`, `--export-all`, `--import`) with `--on-conflict` resolution (`rename`, `replace`, `skip`), and execute pipelines headlessly via `--run-plan` or `--run-file`.

## Sandboxed Scripts

Author and test embedded **Rhai** scripts under **Automation > Scripts**. See [Scripting (Rhai)](scripting.md) for the complete hook types, permissions model, and API reference.
