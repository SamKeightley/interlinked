---
description: CI/CD, container hardening, supply-chain security, dependency vetting, and SemVer release hygiene standards.
---

# DevOps, Containers & Release Standards

- **Hardened, reproducible containers:** Use multi-stage Docker builds, pin base images by explicit version (and digest for production—never `:latest`), run as a dedicated non-root `USER`, include `.dockerignore`, and keep build/dev toolchains out of final runtime images.
- **Least-privilege, SHA-pinned CI workflows:** Pin third-party GitHub Actions to full 40-character commit SHAs (with a version comment), declare explicit minimal `permissions:` blocks (default `contents: read`), and never interpolate untrusted PR titles/bodies directly into `run:` shell commands.
- **Dependency vetting before installation:** Before adding a new third-party package, verify active maintenance, license compatibility, transitive footprint, and zero high/critical CVEs—never pull a heavy dependency for 15 lines of standard-library logic. Commit lockfiles strictly.
- **SemVer, hermetic reproducibility, SLSA provenance & safe self-updates:** Follow Semantic Versioning (`MAJOR.MINOR.PATCH`), generate changelogs from Conventional Commits, and gate releases on bit-for-bit reproducible builds (`SOURCE_DATE_EPOCH`, `--remap-path-prefix` / `-ffile-prefix-map`, deterministic archive order/timestamps), CycloneDX/SPDX SBOM generation, and cryptographic SLSA build provenance attestations. Any automated binary/node self-updater must verify cryptographic signatures and build hashes, perform staged/shadow trial health checks, swap binaries atomically, and roll back automatically on failed startup/self-check.
