# Sequencer

**Sequencer** (`Ctrl+Shift+S`) collects a sample of tokens—such as session identifiers, CSRF tokens, or generated request IDs—and evaluates their statistical randomness across character-level, transition, compression, and FIPS 140-2 bit-level tests.

## Sub-Tabs

Sequencer has three sub-tabs that share the same sample buffer (up to `20,000` tokens):

### 1. Capture

Replays an HTTP request concurrently to collect live tokens:

1. Right-click any exchange in **Proxy**, **Target**, or **Repeater** and choose **Send to Sequencer**. You can edit headers or body fields directly in the template editor before starting (or click **Remove** to unload the request).
2. Choose where to extract each token from the response:
   - **Cookie**: `Set-Cookie` name (leave blank to take the first `Set-Cookie` header).
   - **Header**: response header name (for example `X-Request-Id` or `X-CSRF-Token`).
   - **Form field**: matches an HTML `<input name="..." value="...">` attribute or JSON `"key": "value"` string field.
   - **Regex**: regular expression using capture group `1` (or full match).
3. Set **Format** (`Auto`, `Raw/ASCII`, `Hex`, or `Base64`) and **Samples** (`250`, `500`, `1000`, `2000`, or `5000`). Worker thread count uses `sequencer_threads` from **Settings > Tools > HTTP Client** (default `5`).
4. Click **Start** (and **Stop** or **Clear** as needed). Collected values stream into the **Captured tokens** table.

### 2. Manual load

Evaluates tokens collected outside ForgeProxy:

- Paste tokens (one per line) into the editor or click **Load from file…** to read a `.txt` file.
- Click **Analyse now** to replace the active sample and open **Analysis**, or click **Append to sample** to combine pasted lines with an existing sample (capped at `20,000`).

### 3. Analysis

Displays randomness metrics over the active sample:

- **Scorecard strip**:
  - **Samples** and **Length** (character range).
  - **Entropy**: overall Shannon entropy (`bits/char`) compared against the maximum possible for the observed alphabet (`Excellent` >= 95%, `Moderate` >= 75%, `Poor` < 75%).
  - **FIPS**: overall monobit ratio on decoded binary bytes (`Hex` or `Base64`); shown as `N/A (ASCII text)` when tokens are unencoded ASCII (`Auto` keeps pure 62-character alphanumeric strings in `Raw/ASCII` mode so missing 6-bit Base64 values do not skew bit ratios).
  - **Compression**: Deflate compressed size relative to raw bytes (lower percentages indicate repeating prefixes or structure).
- **Sequence & transition warnings**: alerts when consecutive samples behave like numeric/hex counters or have predictable character-to-character transitions across adjacent tokens.
- **Per-position entropy & Character distribution**: side-by-side view showing Shannon bits at each character index (low bars highlight fixed prefixes or timestamp digits) alongside per-character counts and percentages.
- **Detailed FIPS report** (collapsible, shown once at least `100` tokens are present; `5,000` recommended, `20,000` for formal FIPS 140-2 sizing): ignores length outliers (>5 characters from the median), zero-pads shorter tokens on the left, reports duplicate counts and effective entropy bits at a 1% significance level, and runs per-bit-position **monobit**, **poker**, **runs**, and **long runs** checks.

## Example: Checking Token Unpredictability on `http://localhost:3000`

Collect `500` session cookies or JSON token fields from a local endpoint using [`forgeproxy sequence`](cli.md#cli-sequence):

```bash
# Collect 500 `sid` Set-Cookie values and print the full statistical report
forgeproxy sequence \
  --url http://localhost:3000/api/session \
  --cookie sid \
  --count 500

# Extract a JSON token field via regex and emit machine-readable JSON metrics
forgeproxy sequence \
  --url http://localhost:3000/api/csrf \
  --extract '"csrfToken"\s*:\s*"([^"]+)"' \
  --count 500 \
  --json

# Analyze an existing newline-delimited token dump
forgeproxy sequence --file tokens.txt
```
