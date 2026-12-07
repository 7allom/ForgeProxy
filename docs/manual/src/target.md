# Target

The **Target** tab maintains the structured inventory of every host and endpoint observed by ForgeProxy and controls which targets are in scope for interception, crawling, scanning, and rewrite rules.

## Site Map

The **Site map** sub-tab builds a live tree of origins, directories, and endpoints from proxied traffic, crawls, content discovery, and API imports:

- **Per-branch insights:** Clicking any host or directory node filters the contents table to that subtree and summarizes methods, status codes, MIME types, and findings linked to that branch.
- **API & archive import:** Populate the site map directly from **OpenAPI / Swagger JSON**, **Postman Collection v2**, **HAR 1.2**, or **GraphQL introspection JSON** files.
- **Content discovery:** Launch recursive route and directory enumeration against any branch with streaming wordlists, numeric/charset generators, optional extensions (`.json`, `.txt`, etc.), and automatic soft-404 baseline filtering (also available headlessly as `forgeproxy discover`).
- **Context menu:** Right-click any tree node or table row to add/remove it from scope, start a scan, run content discovery, send a message to [Repeater](repeater.md), [Intruder](intruder.md), [Organizer](organizer.md), or invoke a registered external tool.

## Scope {#scope}

The **Scope** sub-tab defines explicit **Include** and **Exclude** prefix rules:

- **Include rules** match target origins or path prefixes (for example `https://app.example.test` or `https://api.example.test/v1`).
- **Exclude rules** override include rules to protect destructive or out-of-bounds routes (for example `/logout`, `/billing/charge`, or third-party analytics domains).
- Scope rules are respected across **Proxy > Intercept** (*Only in scope*), **Proxy > HTTP history**, **Match and replace** (*In scope only*), the **Crawler/Scanner**, and **Rhai** hooks.
