# Automation

The **Automation** tab brings together ForgeProxy's crawler, active and passive vulnerability scanner, session manager, external tool pipelines, and embedded Rhai scripts.

## Crawling & Discovery

- **HTTP crawler:** Follows same-site links, forms, and redirects up to the configured `--depth` (default `4`) and `--max-pages` (default `1500`) while honoring [Target > Scope](target.md#scope).
- **Headless browser crawl (CDP):** Enable **Browser Crawl** (or `--browser-crawl`) to drive headless Chromium over the Chrome DevTools Protocol. ForgeProxy captures XHR/fetch traffic, syncs browser cookies back into the HTTP engine, and inspects runtime DOM sinks on JavaScript-rendered SPAs.
- **Recorded browser login:** Pass `--browser-login <path>` with a JSON list of steps (`navigate`, `fill`, `click`, `wait`) to authenticate SPAs before crawling.
- **API seeding:** Seed scans from OpenAPI/Swagger JSON (`--from-openapi`), Postman Collection v2 (`--from-postman`), HAR 1.2 (`--from-har`), or GraphQL introspection schemas (`--from-graphql`).

## Scan Profiles, Passive & Active Checks

Choose one of the built-in scan profiles (**Standard**, **Quick Passive**, **Thorough Audit**) or a custom profile stored in your `.forge` project, and tune probe intensity (`passive`, `light`, `standard`, `thorough`):

| Category | What ForgeProxy Checks |
| --- | --- |
| **Passive — Headers & Cookies** | Missing or misconfigured security headers (`CSP`, `HSTS`, `X-Frame-Options`, `CORS`), insecure cookie flags (`Secure`, `HttpOnly`, `SameSite`). |
| **Passive — Content & Secrets** | Sensitive information exposure, leaked tokens/keys, stack traces, debug endpoints, and weak JWT configurations. |
| **Passive — DOM** | Client-side DOM sources and sinks observed in HTML/JS or live CDP browser crawls. |
| **Active — Injection & Routing** | Insertion-point probes for SQL/command/template/XSS/SSRF/open-redirect/path-traversal behaviors. |
| **Active — APIs, Files & TLS** | GraphQL/REST misconfigurations, exposed backup/config files, HTTP method exposure, and TLS weaknesses. |
| **Active — Out-of-Band (OAST)** | Blind server-side callback probes routed through an [Interactor](interactor.md) relay and polled after `--oast-settle-ms` (default `2000 ms`). |

Every finding includes structured **CWE** identifiers, **CVSS 3.1** scoring, **OWASP Top 10** and **ASVS** mappings, confidence (`Tentative`, `Firm`, `Certain`), and full request/response evidence.

## Sessions & Multi-Identity Access Control

- **Cookie jar & login macros:** Configure a `SessionManager` (GUI or `--session-file`) with login macros and session-validity rules so expired sessions refresh automatically mid-scan or mid-Repeater run.
- **Form login:** Supply `--login-user` and `--login-password` (or `FORGEPROXY_LOGIN_PASSWORD` / `--login-password-file`) plus an optional `--login-url`; ForgeProxy also checks whether session identifiers rotate after login.
- **Access-control replay:** Replay authenticated endpoints using a secondary cookie (`--compare-cookie`), secondary authorization header (`--compare-auth`), or stripped credentials (`--compare-anonymous`) to detect horizontal, vertical, or missing authorization flaws.

## Reporting & CI Baseline Gating

- Export findings in **HTML**, **Markdown**, **SARIF 2.1.0**, **XML**, or **JSON**.
- In CI pipelines, pass `--baseline <prior.sarif|json>` together with `--fail-on-findings` or `--fail-on <low|medium|high>` and `--min-confidence <tentative|firm|certain>` to suppress known findings and exit `2` only on newly introduced issues.

## External Tools & Pipelines

- Register shell-free external programs under **Settings > External Tools** using safe argument templates (`{url}`, `{req_file}`, `{res_file}`, `{var:KEY}`).
- Chain tools into reusable multi-step **Pipelines** with configurable step failure policies, export/import portable bundles (`--export`, `--export-all`, `--import`), and execute them headlessly via `--run-plan` or `--run-file`.
- For in-process customization, see [Scripting (Rhai)](scripting.md).
