---
description: Unicode, locale, time-domain, and monetary exactness standards covering grapheme clusters, NFC identifiers, BiDi isolates, Instant/UTC/IANA clocks, and ISO-4217 integer money.
---

# Internationalization, Time & Monetary Exactness

- **Text is not bytes or code points:** Slice, truncate, and step UI text on UAX #29 extended grapheme clusters. Never cut UTF-8 by byte index or UTF-16 by code unit.
- **Normalize identifiers:** Compare and store identifiers in NFC. Use locale-explicit case folding. Keep BiDi isolates around untrusted mixed-direction text.
- **Three time domains:** Elapsed timeouts use a monotonic clock. Historical facts use UTC. Future human schedules store local civil time plus an IANA zone id.
- **Money is integer minor units:** Represent amounts as integer minor units tagged with an ISO-4217 currency. Allocate rounding remainders so split parts sum to the total. Never use IEEE-754 floats for money.
