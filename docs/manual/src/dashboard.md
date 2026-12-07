# Dashboard

The **Dashboard** tab is the operational overview of the active engagement. It summarizes running background tasks, discovered issues, and quick actions without switching tabs.

## Live Status & Quick Actions

- **Proxy status & isolated browser:** Shows the active listener address (`127.0.0.1:8080` by default) and offers a one-click **Open browser** action.
- **New scan:** Opens the scan configuration modal to launch a crawl and audit against a target URL, using a built-in or project scan profile.
- **Passive audit:** Runs passive checks across already-captured traffic in the project.

## Tasks Panel

Tracks active and completed background jobs (crawls, active scans, passive audits, content discovery runs, and external automation pipelines) with live request counts, progress, and stop controls.

## Issue Activity & Reporting

- Lists findings grouped by severity (**High**, **Medium**, **Low**, **Information**) and confidence (**Certain**, **Firm**, **Tentative**).
- Selecting an issue displays its description, remediation guidance, CWE/OWASP/ASVS references, and the HTTP request/response evidence.
- Supports triage states (**New**, **In progress**, **Postponed**, **Done**, **Ignored**) and exporting reports in **HTML**, **Markdown**, **SARIF 2.1.0**, **XML**, and **JSON** formats.

## Event Log & Bottom Drawer

Press `Ctrl+J` (`Cmd+J` on macOS) or click the bottom status strip to open the collapsible drawer for the **Event log** and **All issues** panels from any tab.
