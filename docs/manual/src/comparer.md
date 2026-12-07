# Comparer

The **Comparer** tab computes visual side-by-side diffs between any two captured requests, responses, or arbitrary text snippets.

## Comparing Items

1. Send two items to Comparer from [Proxy > HTTP history](proxy.md#http-history), [Repeater](repeater.md), [Intruder](intruder.md), or paste text directly.
2. Select Item A in the top list and Item B in the bottom list (or run **Compare last two items** from the command palette).
3. Choose **Words** mode for readable HTTP headers/JSON/HTML diffs, or **Bytes** mode for exact binary/whitespace differences.

Added, removed, and modified segments are highlighted using theme-aware diff tokens in both Light and Dark Workstation modes.
