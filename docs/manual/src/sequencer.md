# Sequencer

## Recipe: Test Session Token Entropy from the CLI

Collect 200 tokens directly from a login/token endpoint by extracting a response header or regex capture group, or analyze a file of pre-collected tokens (one per line):

```bash
# Collect 200 Set-Cookie tokens live and print JSON statistics
forgeproxy sequence \
  --url https://app.example.test/api/csrf \
  --extract 'token=([A-Za-z0-9_-]+)' \
  --count 200 \
  --json

# Or analyze tokens saved in a file (one per line)
forgeproxy sequence --file tokens.txt
```

## Interpreting the Analysis

In both the CLI summary and the **Sequencer** tab:

- **Effective entropy (bits):** Estimates total unpredictability across the token sample. Session identifiers should generally exceed 64–128 bits of effective entropy.
- **Character-level frequency & transitions:** Highlights fixed prefixes, timestamps, or low-variance positions where only a few characters ever appear.
- **Bit-level tests (monobit, runs, serial correlation):** Surfaces biased bit positions even when tokens look superficially random in Base64 or hex.
