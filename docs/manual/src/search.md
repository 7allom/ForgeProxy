# Traffic Search & Query Language

Both **Proxy > HTTP history** and **Target > Site map** share a unified query bar backed by SQLite FTS5 full-text search and a fast in-memory metadata evaluator.

## Syntax Basics

- **Implicit AND**: whitespace separates terms (`host:api status:>=400`). Explicit `AND` / `&&` also works.
- **OR & grouping**: use `OR` / `||` and parentheses: `method:POST,PUT (time:>500ms OR size:>10kb)`.
- **Negation**: prefix any term, key, regex, preset, or group with `-` or `NOT`: `-ext:js,css,png`, `-(status:200 host:cdn)`.
- **Bare words & phrases**: type `eyJhbGci` or `"invalid token"` to search across host, path, request/response headers, text bodies, comments, tags, GraphQL operations, and MIME types via FTS5.
- **Inline regex**: wrap patterns in `/.../` (case-insensitive by default; add `/c` for case-sensitive, e.g., `/AdminToken/c`). Regexes scan the **full** captured request/response (up to `max_body_kib`), not just the FTS5 prefix.
- **Comma lists**: shorthand `OR` inside a key (`method:POST,PUT`, `status:401,403,5xx`, `ext:js,css,png,svg`).

## Supported Keys

| Key (Aliases) | Behavior | Examples |
| :--- | :--- | :--- |
| *(bare word / `"phrase"`)* | FTS5 match across all indexed fields | `csrf_token`, `"stack trace"` |
| `/regex/` | Full-message regex (`/pat/c` for case-sensitive) | `/bearer\s+[a-z0-9._-]+/` |
| `host:` | Substring (`=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`, CSV) | `host:api`, `host:=app.test`, `host:^cdn.` |
| `path:` | Substring (`=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`, CSV) | `path:/v1/`, `path:^/admin`, `path:/\d+$/` |
| `method:` (`m:`) | Exact HTTP method (CSV) | `method:POST`, `m:PUT,PATCH,DELETE` |
| `status:` (`s:`) | Exact, class, range, comparison, CSV | `status:403`, `s:4xx`, `status:400..499`, `status:>=500` |
| `req:` | FTS5 on request headers & body, or `/regex/` | `req:grant_type`, `req:/user=\d+/` |
| `res:` (`resp:`) | FTS5 on response headers & body, or `/regex/` | `res:"role"`, `res:/"admin"\s*:\s*true/` |
| `header:` (`h:`) | Header presence or same-line `name=val` / `:=` / `:~` | `header:set-cookie`, `header:authorization=bearer` |
| `req.header:` / `res.header:` | Scoped to request or response headers | `res.header:set-cookie=httponly` |
| `mime:` | Substring match on MIME type (CSV) | `mime:json`, `mime:html,xml` |
| `ext:` | Path file extension without leading dot (CSV) | `-ext:js,css,png,jpg,svg,woff2,ico` |
| `size:` (`len:`) | Response bytes (`b`, `kb`/`kib`, `mb`/`mib`), range/cmp | `size:>10kb`, `size:500..4096` |
| `time:` (`ms:`) | Round-trip time (`ms`, `s`), range/cmp | `time:>500ms`, `time:100ms..2s` |
| `has:` | Presence flags (CSV) | `has:cookie`, `has:auth`, `has:body`, `has:json`, `has:graphql`, `has:highlight`, `has:comment`, `has:tag` |
| `source:` (`tool:`) | Originating tool (CSV) | `source:Proxy`, `tool:Repeater,Scanner` |
| `row:` (`id:`) | Numeric history ID, range/cmp, CSV | `id:42`, `row:100..200` |
| `tag:` (`tags:`) | User tag substring | `tag:idor` |
| `comment:` (`note:`) | User comment substring | `comment:bypass` |
| `highlight:` | Row highlight color name | `highlight:red` |
| `op:` (`graphql:`) | GraphQL operation name or kind | `op:mutation`, `graphql:GetUser` |
| `proto:` (`protocol:`) | HTTP protocol | `proto:h2` |
| `json:` | JSON body path/value (`path`, `=`, `:=`, `!=`; dotted + `[i]`) | `json:user.role=admin`, `json:items[0].id!=0` |
| `preset:` (`p:`) | Expand a saved or built-in preset | `preset:no-static`, `-p:errors-only` |

## Saved & Built-in Presets

Open the **Presets** dropdown next to the query bar to apply (`preset:<name>`), append (`+`), save, rename, or delete presets. Presets resolve in precedence order **Project -> Global -> Built-in** (up to 8 levels of nesting; cycles are caught and highlighted).

- **Project presets** are saved in the `.forge` file.
- **Global presets** are saved in `settings.json` and available across all projects.
- **Built-in presets** (6):
  - `no-static` — hides common static asset extensions and media/font/CSS MIME types.
  - `errors-only` — `status:>=400`
  - `api-json` — `mime:json OR path:/api/ OR has:graphql`
  - `auth-traffic` — `has:auth OR has:cookie OR path:login,auth,oauth,token,session`
  - `mutations` — `method:POST,PUT,PATCH,DELETE`
  - `slow-requests` — `time:>1s`

## Autocomplete & Error Handling

- As you type in the query bar, an inline autocomplete popup suggests keys, enum values (`method:`, `status:`, `has:`, `source:`), presets, and cached `host:` / `mime:` values from the current history. Navigate with `Up`/`Down`, accept with `Tab` or `Enter`, and dismiss with `Esc`.
- Syntax or preset errors display an inline `!` badge with the exact reason on hover without clearing the table.

## Indexing Limits & Backfill

- **FTS5 limits**: text queries index up to **16 KiB** of headers and **64 KiB** of text body per message. Binary MIME types (images, audio, video, fonts, archives, PDFs, Wasm) and bodies with NUL or >30% control bytes skip body indexing while still indexing headers.
- **Full-body queries**: `/regex/` and `json:` inspect the full captured message up to `max_body_kib`.
- **Upgrading older `.forge` files**: projects with <= 2,000 entries backfill synchronously on open; larger projects backfill in background chunks of 250 entries (resumable across restarts) with an `Indexing history (X / Y)…` status indicator.
