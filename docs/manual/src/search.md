# Traffic Search & Query Language

Both **Proxy > HTTP history** and **Target > Site map** share a unified query bar backed by SQLite FTS5 full-text search and a fast in-memory metadata evaluator.

## Syntax Basics

- **Implicit AND**: whitespace separates terms (`host:api status:>=400`). Explicit uppercase `AND` or `&&` also works.
- **OR & grouping**: use uppercase `OR` or `||` and parentheses: `method:POST,PUT (time:>500ms OR size:>10kb)`. Lowercase `and`, `or`, and `not` are treated as ordinary search words.
- **Negation**: prefix any term, key, regex, preset, or group with `-` or uppercase `NOT`: `-ext:js,css,png`, `-(status:200 host:cdn)`. A standalone `-` surrounded by spaces searches for a literal hyphen.
- **Precedence** (highest to lowest): `(...)` -> `-` / `NOT` -> implicit AND / `AND` / `&&` -> `OR` / `||`.
- **Bare words & phrases**: type `eyJhbGci` or `"invalid token"` (use `\"` and `\\` inside quotes) to search across host, path, request/response headers, text bodies, comments, tags, GraphQL operations, and MIME types via FTS5. URLs containing `://` (such as `https://app.test`) are treated as bare words rather than `key:value` filters.
- **Inline regex**: wrap patterns in `/.../` (case-insensitive by default; `/i` is explicit case-insensitive, `/c` is case-sensitive, e.g., `/AdminToken/c`). Escape literal slashes with `\/`; `/` inside `[...]` does not close the pattern. Regexes scan the **full** captured request/response (up to `max_body_kib`), not just the FTS5 prefix, with a 1 MiB NFA size limit.
- **Keys are case-insensitive**: `host:api` and `HOST:api` are equivalent.
- **Comma lists**: shorthand `OR` inside keys that accept lists (`method:POST,PUT`, `status:401,403,5xx`, `ext:js,css,png,svg`).

## Operators

All text comparisons are **case-insensitive** (except `/regex/c`). Quoting a value (`host:"^cdn."` or `path:"?id=1"`) disables prefix operators (`=`, `~`, `^`, `$`), `*`/`?` globbing, and CSV splitting on general text keys (`host:`, `path:`, `method:`, `mime:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:`). It does **not** disable splitting inside `header:`/`req.header:`/`res.header:` (use `:=` or `:~` for literal header values), `json:`, `ext:`, `source:`, `has:`, or numeric keys.

| Operator | Meaning | Supported Keys | Examples |
| :--- | :--- | :--- | :--- |
| `=` | Exact match (single `=`, not `==`; optional on numeric keys) | `host:`, `path:`, `mime:`, `method:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:`, `header:` (name & `name=value`), `status:`, `size:`, `time:`, `row:`/`id:`, `json:` (`path=val`) | `host:=app.test`, `highlight:=none`, `status:=200`, `json:user.role=admin` |
| `:=` | Exact literal value match (does not interpret `^`, `$`, `*`, `?`; alias for `=` on `json:`) | `header:` / `req.header:` / `res.header:` (`name:=val`), `json:` (`path:=val`) | `header:x-env:=prod`, `json:ok:=true` |
| `~` | Explicit substring match (overrides exact-match default) | `host:`, `path:`, `mime:`, `method:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:`, `header:` (name & `name=value`) | `header:~x-custom`, `method:~PO` |
| `:~` | Literal substring value match (does not interpret `^`, `$`, `*`, `?`) | `header:` / `req.header:` / `res.header:` (`name:~val`) | `res.header:set-cookie:~httponly` |
| `^` | Starts-with (prefix) match | `host:`, `path:`, `mime:`, `method:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:`, `header:` (name & `name=value`) | `host:^cdn.`, `path:^/admin`, `header:^x-rate`, `header:authorization=^bearer`, `tag:^auth-` |
| `$` | Ends-with (suffix) match | `host:`, `path:`, `mime:`, `method:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:`, `header:` (name & `name=value`) | `host:$.internal`, `path:$.json`, `mime:$+json`, `header:$-token`, `op:$Mutation` |
| `*` / `?` | Full-string glob (`*` = any chars, `?` = single char). No backslash escape; quote (`"..."`), prefix with `~`, or use `/regex/` for literal `*`/`?`. Prefix operators (`=`, `~`, `^`, `$`) take precedence over globbing. | `host:`, `path:`, `mime:`, `method:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:`, `header:` (name & `name=value`) | `host:*.example.com`, `path:/api/v?/users*`, `header:x-*-id` |
| `/regex/[i\|c]` | Regular expression (`/i` case-insensitive default, `/c` case-sensitive). On `path:`, simple `/a/b/` with no regex metacharacters and no `/c` flag matches literal substring `/a/b/` instead. | Bare `/regex/`, `req:`, `res:`, `host:`, `path:`, `mime:`, `method:`, `tag:`, `comment:`, `highlight:`, `op:`, `proto:` | `/bearer\s+\S+/`, `path:/\/users\/\d+$/`, `comment:/CVE-\d{4}-\d+/c` |
| `!=` | Scalar not-equal (path must exist and hold a JSON scalar; for other keys, negate with `-key:val`) | `json:` (`path!=val`) | `json:items[0].id!=0`, `json:error!=null` |
| `<`, `<=`, `>`, `>=` | Numeric comparison | `status:`, `size:`, `time:`, `row:`/`id:` | `status:>=500`, `size:>10kb`, `time:<=250ms`, `id:>100` |
| `lo..hi` | Inclusive numeric range (`lo <= value <= hi`) | `status:`, `size:`, `time:`, `row:`/`id:` | `status:400..499`, `size:1kb..50kb`, `time:100ms..2s`, `row:10..50` |
| `a,b` (CSV) | Shorthand `OR` across unquoted values (each item keeps its own operator on keys that support operators) | `host:`, `path:`, `mime:`, `method:`, `ext:`, `source:`, `has:`, `status:`, `size:`, `time:`, `row:`/`id:` | `host:^api.,$.internal`, `status:200,400..404,>=500`, `has:cookie,auth` |

## Supported Keys

| Key (Aliases) | Behavior | Examples |
| :--- | :--- | :--- |
| *(bare word / `"phrase"`)* | FTS5 match across all indexed fields | `csrf_token`, `"stack trace"` |
| `/regex/` | Full-message regex (`/pat/i` default, `/pat/c` case-sensitive) | `/bearer\s+[a-z0-9._-]+/` |
| `host:` | Substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`, CSV | `host:api`, `host:=app.test`, `host:^cdn.`, `host:$.internal` |
| `path:` | Substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`, CSV (simple `/v1/` with only letters, digits, `_`, `-`, `/` and no `/c` matches literal substring) | `path:/v1/`, `path:^/admin`, `path:$.json`, `path:/\d+$/` |
| `method:` (`m:`) | Exact default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`, CSV | `method:POST`, `m:PUT,PATCH,DELETE` |
| `status:` (`s:`) | Exact, `Nxx` class, range `..`, `=`/`<`/`<=`/`>`/`>=`, CSV | `status:403`, `s:4xx`, `status:400..499`, `status:>=500` |
| `req:` | FTS5 on request headers & body, or `/regex/[i\|c]` | `req:grant_type`, `req:/user=\d+/` |
| `res:` (`resp:`) | FTS5 on response headers & body, or `/regex/[i\|c]` | `res:"role"`, `res:/"admin"\s*:\s*true/` |
| `header:` (`h:`) | Header presence (`name`) or same-line match (`name=val`, `name:=val`, `name:~val`; checked in order `:=`, `:~`, `=`). Name defaults to exact, `=val` defaults to substring; both support `=`, `~`, `^`, `$`, `*`/`?` glob. Does not accept `/regex/`. | `header:set-cookie`, `header:^x-rate`, `header:authorization=^bearer` |
| `req.header:` / `res.header:` (`resp.header:`) | Same as `header:`, scoped to request or response headers | `res.header:set-cookie:~httponly`, `req.header:x-api-key` |
| `mime:` | Substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`, CSV | `mime:json`, `mime:$+json`, `mime:html,xml` |
| `ext:` | Path file extension (leading `.` stripped automatically, case-insensitive, CSV) | `-ext:js,css,png,jpg,svg,woff2,ico` |
| `size:` (`len:`) | Response bytes; units `b` (default), `kb`/`kib` (1,024 B), `mb`/`mib` (1,048,576 B); decimals, range/cmp, CSV | `size:>10kb`, `size:0.5mb..2mb`, `size:0,>4096` |
| `time:` (`ms:`) | Round-trip time; units `ms` (default), `s` (1,000 ms); decimals, range/cmp, CSV | `time:>500ms`, `time:100ms..1.5s` |
| `has:` | Presence flags (CSV is `OR`; space-separate for `AND`): `cookie` (`cookies`: `Cookie`/`Set-Cookie`), `auth` (`authorization`: `Authorization`/`Proxy-Authorization`/`X-Api-Key`), `body` (non-empty), `json` (non-binary body starting with `{` or `[`), `graphql` (`gql`, `op`), `highlight` (`highlighted`), `comment` (`note`), `tag` (`tags`) | `has:cookie,auth`, `has:json has:comment`, `has:gql` |
| `source:` (`tool:`) | Exact originating tool name (case-insensitive, CSV) | `source:Proxy`, `tool:Repeater,Scanner` |
| `row:` (`id:`) | Numeric history ID, range/cmp, CSV | `id:42`, `row:100..200`, `id:1,5,>50` |
| `tag:` (`tags:`) | User tag substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/` (single value, no CSV) | `tag:idor`, `tag:^auth-`, `tag:=confirmed` |
| `comment:` (`note:`) | User comment substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/` (single value, no CSV) | `comment:bypass`, `note:^todo:` |
| `highlight:` | Highlight color name substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/`; special exact values `=none` and `=any` | `highlight:red`, `highlight:=any`, `highlight:=none` |
| `op:` (`graphql:`) | GraphQL operation name/kind substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/` | `op:mutation`, `graphql:^Get`, `op:$User` |
| `proto:` (`protocol:`) | HTTP protocol label (`HTTP/1.1`, `HTTP/2`, `h1`, `h2`) substring default; supports `=`, `~`, `^`, `$`, `*`/`?` glob, `/re/` | `proto:h2`, `protocol:^HTTP/1` |
| `json:` | JSON body path/value across response then request (`path`, `path=val`, `path:=val`, `path!=val`; dotted keys + `[i]` or `.i` array indices). Strings, `true`/`false`, and `null` compare case-insensitively; numbers match exact text or float within `f64::EPSILON`; `!=` requires the path to exist and hold a scalar. | `json:user.role=admin`, `json:items[0].id!=0`, `json:meta.next` |
| `preset:` (`p:`) | Expand a saved or built-in preset (case-insensitive) | `preset:no-static`, `-p:errors-only` |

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

- **FTS5 limits**: text queries index up to **16 KiB** of headers and **64 KiB** of text body per message. Binary MIME types (`image/*`, `audio/*`, `video/*`, `font/*`, `application/octet-stream`, `application/pdf`, `application/zip`, `application/gzip`, `application/wasm`, `application/vnd.ms-fontobject`) and bodies whose first **512 bytes** contain NUL or >30% non-whitespace ASCII control bytes (`< 0x20`, excluding `\t`, `\n`, `\r`) skip body indexing while still indexing headers.
- **Full-body queries**: `/regex/` and `json:` inspect the full captured message up to `max_body_kib`.
- **Upgrading older `.forge` files**: projects with <= 2,000 entries backfill synchronously on open; larger projects backfill in background chunks of 250 entries (resumable across restarts) with an `Indexing history (X / Y)…` status indicator.
