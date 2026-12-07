# Sequencer

The **Sequencer** tab evaluates the statistical randomness and predictability of session identifiers, anti-CSRF tokens, password-reset tokens, and other sensitive values.

## Collecting Tokens

You can supply token samples in two ways:

- **Live capture:** Configure a request template, specify where to extract the token in each response (a response header name or a regular expression with one capture group), set a sample count, and click **Start**.
- **Manual / file load:** Paste tokens (one per line) or load a text file of pre-collected tokens.

## Statistical Analysis

Once a sample set is collected, Sequencer computes:

- **Overall quality summary** and estimated effective entropy bits.
- **Character-level frequency and transition analysis** across each token position.
- **Bit-level randomness tests** (monobit balance, runs, and serial correlation) to highlight biased or predictable bit positions.

You can run the same analysis headlessly from the command line with `forgeproxy sequence` (see [CLI Reference](cli.md#cli-sequence)).
