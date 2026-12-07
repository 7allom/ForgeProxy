# Intruder

The **Intruder** tab automates parameterized HTTP request replay using **parameter substitution matrices**, **indexed test vectors**, and streaming **input iteration sets**.

## Insertion Points

Mark variable positions in a raw HTTP request by wrapping values with section signs (`§`), for example:

```http
GET /items?id=§1234§&tag=§test§ HTTP/1.1
Host: app.example.test
```

Use **Auto-add §** (or the command palette) to mark query, form, JSON, and cookie values automatically, or **Clear §** to remove all markers.

## Parameter Substitution Matrices

Choose how input iteration sets are combined across marked positions:

- **Sniper:** Uses a single input iteration set and substitutes one marked position at a time while leaving all other positions at their original values.
- **Battering Ram:** Uses a single input iteration set and places the same value into every marked position simultaneously.
- **Pitchfork:** Uses one input iteration set per marked position and iterates them in lockstep (index 0 with index 0, index 1 with index 1, etc.).
- **Cluster Bomb:** Computes the Cartesian product across all marked positions' input iteration sets, testing every combination.

## Input Iteration Sets & Lazy Generators

Input sets are evaluated lazily by index so large runs stay within ForgeProxy's memory budget:

- **Simple list / file:** Load values line-by-line from a user file via the native file picker without pre-allocating huge lists in memory.
- **Numbers:** Generate numeric ranges with `from`, `to`, `step`, optional zero-padding, and optional prefix (for example `1` to `500` or `0000` to `1000`).
- **Charset combinations:** Generate strings over a character set and length range (`min..=max`) by index math.
- **Rhai Input Generator:** Delegate value generation to a sandboxed [Rhai script](scripting.md#input-generators) implementing `item_at(index)` or `generate(count)`.

## Processing Rules, Grep, Extract & Baseline Diffing

- **Processing & encoding:** Apply prefix/suffix, URL encoding, Base64, or hashing rules before substitution.
- **Grep match & Grep extract:** Flag responses matching literal substrings or regular expressions, and extract capture group 1 into a dedicated results column.
- **Baseline comparison:** Send an unmodified baseline request and highlight responses whose status code, length, or content differs from the baseline.
- **Throttling & retries:** Configure worker thread concurrency, inter-request delay (`ms`), retry count, and automatic backoff on HTTP `429`/`503`.
- **Save & load:** Export and reload attack configurations as JSON, or export result tables to CSV.
