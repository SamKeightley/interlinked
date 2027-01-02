# NIST ACVP & Project Wycheproof Test Vectors

This directory contains curated, unmodified subsets of official cryptographic
known-answer test (KAT) vectors used by `tests/nist_wycheproof_vectors.rs` to
verify `interlinked-crypto` byte-for-byte.

## Provenance & Licenses

- **NIST ACVP (`fips203/`, `fips204/`, `fips205/`)**:
  Derived from the official NIST Automated Cryptographic Validation Protocol
  (ACVP) server `internalProjection.json` test suites for:
  - **FIPS 203 (`ML-KEM-768`)**: `keyGen`, `encapsulation`, `decapsulation`
    (valid + implicit rejection), `encapsulationKeyCheck` (§7.2), and
    `decapsulationKeyCheck` (§7.3).
  - **FIPS 204 (`ML-DSA-65`)**: `keyGen`, `sigGen` (pure deterministic +
    internal hedged), and `sigVer` (valid + negative tamper cases).
  - **FIPS 205 (`SLH-DSA-SHAKE-128f` & `SLH-DSA-SHAKE-256s`)**: `keyGen`,
    `sigGen`, and `sigVer` (valid + negative tamper cases).
  NIST ACVP test vectors are public domain works of the U.S. Government
  (redistributed via `stkeights/credits-protocol` under `Apache-2.0`).

- **Project Wycheproof (`wycheproof/`)**:
  Derived from Google / C2SP Project Wycheproof (`Apache-2.0`):
  - `chacha20_poly1305_test.json`: valid KTV, edge-case Poly1305/ciphertext/tag
    vectors, modified-tag/tamper rejections, and invalid nonce sizes.
  - `x25519_test.json`: valid KTV/edge-case vectors, low-order points,
    non-canonical `u >= p` encodings, and quadratic-twist points.
