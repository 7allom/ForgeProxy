# Dashboard, Findings & Scanning

The **Dashboard** (`Ctrl+Shift+D`) is the central command view for project status, passive and active scanning, and unified findings triage. It is organized into three sub-tabs: **Overview**, **Findings**, and **Tasks**.

## Overview

- **Status cards**: live project name (disk vs. temporary), proxy listener state (clicks to **Proxy**), active scope rule summary (clicks to **Target > Scope**), and running scans / external tools counts.
- **Quick actions**: **New scan**, **Passive audit** (runs passive checks over existing captured traffic), and **Open browser**.
- **Severity summary**: aggregates all project findings (from scan tasks, manual entries, and imported external tools) across `Critical`, `High`, `Medium`, `Low`, `Info`, and `False Positive`. Clicking a severity jumps to **Dashboard > Findings** filtered to that level.
- **Tasks at a glance**: toggle **Live Passive Crawl** (`Capturing`) or Pause/Resume/Stop active scans directly.
- **Recent events**: compact preview that opens the bottom **Event log** drawer (`Ctrl+J`).

## Findings Workspace & Triage

**Dashboard > Findings** (and the compact side-by-side **Findings** tab in the bottom drawer) displays all project findings in one unified table (`Finding`, `Host / Path`, `Point`, `Severity`, `Confidence`, `Status`, `Source`).

### Filtering, Importing & Exporting

- **Toolbar controls**:
  - **Import…**: always enabled; auto-detects **SARIF 2.1.0**, **ForgeJSON**, and **Nuclei JSONL** files and merges findings with deduplication.
  - **Export**: writes filtered findings as **HTML**, **Markdown**, **SARIF 2.1.0**, **JSON**, or **XML**.
  - **Filters**: Source (`All sources`, `Imported`, or a specific scan task), free-text search (name, host, path, insertion point, CWE, notes), minimum severity, minimum confidence (`Tentative`, `Firm`, `Certain`), status (`New`, `Confirmed`, `FalsePositive`, `AcceptedRisk`, `Resolved`), and `Include FP`.
- **Manual findings**: click **Add manual finding…** (or right-click a request in Proxy, Target, or Repeater) to record custom findings with evidence.

### Triage & Cross-Tab Handoff

Select a finding (click or `Up`/`Down` arrows) to inspect it in the lower **Evidence & Triage Inspector**:

- **Triage bar**: change **Status**, set a **Severity override**, toggle **Mark as false positive / Undo false positive**, and edit persisted **Analyst notes**.
- **Metadata & guidance**: CWE ID (backed by bundled MITRE CWE 4.21 catalog—46 CWEs across 67 check definitions), background, remediation, and highlighted Request/Response evidence with in-evidence search and copy buttons.
- **Cross-tab actions** (inspector action bar and row right-click menu): **Send to Repeater**, **Send to Intruder**, **Send to External Tool** (with `Open in Terminal`), or jump to HTTP history. Imported findings without raw HTTP evidence automatically synthesize a `GET` request from the target URL.

## Tasks & Automated Scanning

Open **Dashboard > Tasks** or click **New scan** to configure and monitor scans:

- **Live Passive Crawl**: runs 28 passive checks continuously on captured traffic when `Capturing` is enabled (headers, cookies, secrets/info disclosure, content/SRI/outdated libraries, DOM sinks, plus user Rhai `PassiveCheck` scripts).
- **Scan Profiles**: choose **Standard**, **Quick Passive**, **Thorough Audit**, or custom profiles defined in **Settings > Tools > Scanner**.
- **Audit Intensities**:
  - `PassiveOnly`: crawl + 28 passive checks + CSRF form checks + Rhai `PassiveCheck` scripts.
  - `Light`: adds reflected XSS/input reflection, SQL error probes, open redirect, host header injection, CORS origin reflection, and exposed file probes.
  - `Standard` (default): adds SSTI, path traversal, XPath/LDAP injection, CRLF injection, HTTP verb tampering, backup file probes, GraphQL checks (introspection, field suggestions, batching, alias limit, CSRF), JWT weak HMAC/unverified signature checks, TLS cert/legacy protocol checks, WebSocket cross-origin checks, and extended insertion points.
  - `Thorough`: adds timing-based SQL/command injection and prototype pollution probes.
- **SPA / Headless Browser Crawl**: enable Chromium CDP crawling (`--browser-crawl` in CLI) to discover client-rendered routes, capture XHR/fetch requests, replay login steps, and detect runtime DOM findings.
- **Out-of-Band (OAST) Checks**: when an [Interactor](interactor.md) relay is configured, the scanner plants canaries for blind SSRF, blind XXE, and out-of-band command injection.
- **Multi-User Access Control**: when [User Identities](authentication.md#user-identities-multi-user-testing) are configured, protected endpoints are replayed under secondary/anonymous identities to flag authorization flaws.
- **Per-Task Controls**: Pause, Resume, Stop, Remove, inspect the virtualized **Scan log**, or click **View findings** to filter the Findings tab to that task.
