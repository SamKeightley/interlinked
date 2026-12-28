---
name: unicode-and-locale-safety
description: Audits grapheme slicing, NFC identifiers, and BiDi isolates. Use when changing user-facing text or locale logic. Skip numeric-only diffs.
---

# Unicode and Locale Safety

Keep user-facing text and identifiers correct across scripts, emoji, and mixed direction.

## Steps

1. Find every truncate, slice, cursor step, reverse, or length check on user text. Confirm it uses grapheme clusters, not bytes or UTF-16 units.
2. Confirm identifier compare/store paths NFC-normalize and use locale-explicit case folding.
3. Confirm untrusted mixed-direction text is wrapped in BiDi isolates before render or log.
4. Run vectors for ZWJ emoji, combining marks, NFC vs NFD, and RTL isolates. Report `PASS` or `BLOCKED` with the failing cases.
