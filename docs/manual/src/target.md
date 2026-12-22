# Target, Scope & Discovery

The **Target** workspace (`Ctrl+Shift+T`) organizes every observed origin and path into a hierarchical tree, controls project-wide scope, browses finding definitions, and runs active route/content discovery.

## Site Map

**Target > Site map** builds a live tree of origins and path segments from captured history (bounded to 2,000 origins and 50,000 nodes; stores only history IDs so bodies are never duplicated in RAM).

- **Filtering**: uses the same [unified FTS5 query bar](search.md), `Scope only` toggle, and **Presets** dropdown as HTTP history.
- **Branch insights**: selecting an origin or directory shows aggregated **Findings (N)** under that branch alongside the child requests table and Request/Response viewer.
- **API & Traffic Import**: import **OpenAPI 3.x / Swagger 2.0** (JSON or YAML), **Postman Collections v2.0/v2.1**, **HAR 1.2**, or **GraphQL introspection JSON** (up to 64 MiB) to seed the Site Map and scans.
- **Right-click actions on any tree node or branch**:
  - **Add host to scope** / remove from scope.
  - **Scan branch** (launches a scan rooted at that URL).
  - **Discover branch** (opens **Target > Discovery** pre-filled with that base URL).
  - **Open in Terminal** (exports `$URLS` and `$HOSTS` temp files for the branch).
  - **External tools** (passes deduplicated `{urls_file}` and `{hosts_file}` to any registered tool).

## Scope

**Target > Scope** defines which URLs are in scope for filtering, interception (`Intercept only in scope`), Match & Replace (`In scope only`), active scanning, Rhai `send_request`, and Discovery.

- **Precedence**: **Exclude** rules always win over **Include** rules. When the Include list is empty (or all include rules are disabled), all non-excluded URLs are considered in scope.
- **Simple mode**: matches by URL prefix (scheme, host with optional `*.domain` / subdomain toggle, port, and normalized segment-boundary path).
- **Advanced mode**: matches `protocol` (`Any` / `HTTP` / `HTTPS`) plus independent regular expressions for `host`, `port`, and `file` (path + query).

## Definitions

**Target > Definitions** is an offline reference browser for all **67** scanner check definitions and their linked **MITRE CWE 4.21** metadata (46 unique CWEs), including default severity, description, and mitigations.

## Discovery

**Target > Discovery** enumerates hidden routes, files, and nested directories under a base URL using lazy input iteration sets.

- **Input sources**: wordlist file (streamed from disk), number range, character set, manual list, or optional automatic seeding from existing **Site Map** path segment names.
- **Extensions**: comma-separated suffixes appended to each candidate (e.g., `"", ".json", ".bak"`).
- **Recursive BFS**: explores discovered directories up to `max_depth` (default `2`, max `6`), capped by `max_requests` (default `2,000`, max `50,000`).
- **Soft-404 baseline filtering**: probes two random nonces per directory (extensionless and `.txt`) to filter out SPA catch-all routes and custom 404 pages automatically.
- **Rate limiting & auth**: respects concurrency (default `8`, max `32`), inter-request delay, retries, 429/503 backoff, Target Scope (optional), custom headers, and the active `SessionManager`. Discovered hits stream into SQLite history and the Site Map.
