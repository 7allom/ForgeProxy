# Intruder

The **Intruder** tab automates parameterized HTTP request testing using **parameter substitution matrices**, **indexed test vectors**, and streaming **input iteration sets** — without loading large wordlists into RAM.

## Marking Insertion Points

Send any request to Intruder (`Ctrl+I` / `Cmd+I`) or paste a raw HTTP request into the **Positions** editor. Wrap variable segments with section signs (`§`):

```http
POST /api/orders/§1234§/items HTTP/1.1
Host: app.example.test
Content-Type: application/json

{"sku": "§test§", "qty": 1}
```

- **Auto-add §:** Automatically detects query parameters, form fields, cookies, and JSON values and wraps each value in `§...§`.
- **Add § / Clear §:** Mark a highlighted selection or strip all markers at once.
- Target URL and the `Host` header stay synchronized automatically; you can override the destination scheme/host/port independently if needed.

## Parameter Substitution Matrices

Choose one of four matrix modes depending on how many marked positions and input iteration sets you have:

| Mode | Sets Used | How Values Substitute Across Positions (`P1`, `P2`) |
| --- | --- | --- |
| **Sniper** | 1 set (`A, B`) | Substitutes one position at a time, keeping other positions at their original values: `(A, orig2)`, `(B, orig2)`, `(orig1, A)`, `(orig1, B)`. |
| **Battering Ram** | 1 set (`A, B`) | Substitutes the same value into every marked position simultaneously: `(A, A)`, `(B, B)`. |
| **Pitchfork** | 1 set per position (`[A, B]`, `[1, 2]`) | Iterates sets in parallel by index: `(A, 1)`, `(B, 2)`. Stops at the shortest set. |
| **Cluster Bomb** | 1 set per position (`[A, B]`, `[1, 2]`) | Cartesian product of every set: `(A, 1)`, `(A, 2)`, `(B, 1)`, `(B, 2)`. |

## Input Iteration Sets & Lazy Generators

Every input source is evaluated lazily by index so even multi-million-entry runs use constant memory:

- **File / wordlist:** Stream one value per line from a user-selected file via the native file picker (`rfd`).
- **Simple list:** Enter small inline test vectors directly in the UI.
- **Numbers:** Generate numeric ranges (`FROM`, `TO`, `STEP`, optional zero-padding `PAD`, optional `PREFIX`) via index math — for example `0:1000:10:4` produces `0000`, `0010`, `0020`, ...
- **Charset combinations:** Generate all strings over a character set and length range (`min..=max`) by base-N index conversion.
- **Rhai Input Generator:** Delegate value generation to a sandboxed [Rhai script](scripting.md#input-generators) implementing `fn item_at(index)`.

## Processing Rules, Grep, Extract & Baseline Diffing

- **Value processing:** Chain rules per input set (add prefix/suffix, URL-encode, Base64-encode, hex-encode, hash) before substitution. By default, URL-unsafe delimiter characters (` `, `&`, `=`) are percent-encoded unless raw substitution is enabled.
- **Grep match:** Define literal or `re:<regex>` patterns to flag matching responses with a checkmark column.
- **Grep extract:** Define named regular expressions (`name=regex`) whose capture group 1 is extracted into its own sortable results column.
- **Baseline comparison:** Send an unmodified baseline request first, then compute status/length/content diffs against the baseline (and optionally filter to *Only differences*).
- **Resource pool:** Control concurrent worker threads (default `10`), inter-request delay (`ms`), retry count (default `2`), and automatic pause/backoff on HTTP `429` or `503`.
- **Save, load & export:** Save and reload complete Intruder setups as JSON (`--attack-config` in the CLI) and export result tables to CSV.
