# Target

The **Target** tab organizes every host and endpoint observed through the proxy, crawler, or API imports, and controls which targets are in scope for interception and testing.

## Site Map

The **Site map** sub-tab displays a hierarchical tree of hosts, directories, and endpoints:

- **Tree navigation:** Expand any origin to inspect paths, query endpoints, and static resources.
- **Branch insights:** Selecting a host or branch filters the contents table to that subtree and summarizes HTTP methods, status codes, MIME types, and linked findings.
- **API schema import:** Seed the site map directly from **OpenAPI/Swagger JSON**, **Postman Collection v2**, **HAR 1.2**, or **GraphQL introspection JSON** files.
- **Context actions:** Right-click any node or row to add/remove it from scope, launch a scan, run content discovery, send a message to [Repeater](repeater.md), [Intruder](intruder.md), [Organizer](organizer.md), or invoke a registered [Automation](automation.md) tool.

## Scope

The **Scope** sub-tab defines explicit **Include** and **Exclude** prefix rules:

- **Include rules** specify target origins or path prefixes (for example `https://app.example.test` or `https://api.example.test/v1`).
- **Exclude rules** suppress noisy or destructive paths (for example `/logout`, `/static/`, or third-party telemetry hosts).
- Scope rules are honored by **Proxy > Intercept** (when *Only in scope* is enabled), **HTTP history** filters, the **Crawler/Scanner**, and **Match & Replace** rules marked *In scope only*.
