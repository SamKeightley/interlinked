---
name: release-and-supply-chain
description: >-
  Verifies release pipelines for bit-exact reproducible builds, CycloneDX/SPDX
  SBOM and VEX generation, SLSA provenance attestations, progressive canary
  rollouts, and automated rollback gates. Use before tagging or publishing releases.
---

# Release & Supply-Chain Integrity Audit

## Trigger & Scope
Run before cutting a SemVer release, publishing binaries/containers/packages, or modifying release, signing, artifact-publishing, or progressive rollout workflows.

## Deterministic Pre-Flight
- Inspect release build flags, linker/compiler path-remapping settings, archive creation scripts, SBOM/VEX generators, signing/attestation steps, and rollout manifests.
- Verify dependency lockfiles are clean, vulnerability policy gates are current, and release notes match Conventional Commits / SemVer bump rules.

## Protocol
1. **Bit-Exact Reproducible Builds:** Enforce `SOURCE_DATE_EPOCH`, path remapping (`--remap-path-prefix` / `-ffile-prefix-map` / `-trimpath`), sorted archive member order, normalized file permissions/mtimes/owners, and deterministic compression (e.g., `gzip -n`).
2. **SBOM & VEX Generation:** Emit machine-readable **CycloneDX** or **SPDX** SBOMs for every shipped artifact (binary, container image, package) alongside a **VEX** (Vulnerability Exploitability eXchange) document triaging known upstream CVEs (`not_affected` with justification vs. fixed).
3. **Cryptographic SLSA Provenance:** Generate signed **SLSA** build provenance attestations (e.g., GitHub Artifact Attestations / Sigstore Cosign via keyless OIDC) bound to the exact artifact digest and immutable source commit SHA.
4. **Progressive Canary / Flag Rollouts:** Deliver changes incrementally (canary %, ring, or feature-flag cohort) with explicit soak windows and live SLI comparison against the control baseline—never big-bang 100% flips for risky changes.
5. **Automated Rollback Gates:** Wire objective abort metrics (error-rate delta, p99 latency regression, crash-loop/health-probe failure) to automatic rollback or binary self-update revert without human intervention.

## Kill-List
- Shipping artifacts containing embedded build host paths, wall-clock timestamps, or non-deterministic archive tar headers.
- Publishing releases without an attached SBOM, signed provenance attestation, or digest-pinned checksums.
- Big-bang rollouts lacking automated rollback triggers or self-updaters that overwrite binaries non-atomically without signature verification.

## Oracle / Self-Disproof
- **Double-Build Bit-Exact Proof:** Build the release artifact twice in two distinct directories and timestamps (with identical `SOURCE_DATE_EPOCH`) and assert identical SHA-256 digests (`diff` / `diffoscope` reports zero differences).
- **Attestation & Rollback Proof:** Verify the published artifact's SLSA signature and SBOM digest offline (`gh attestation verify` / `cosign verify-attestation`), and dry-run or simulate a canary health failure to confirm automatic rollback triggers cleanly.

## Hard Verdict
- If double-build hashes match bit-for-bit, SBOM/VEX + SLSA verification succeed, and progressive rollout/rollback gates are wired, issue **`PASS — Release & Supply Chain Verified`** with artifact SHA-256 digests.
- Otherwise issue **`BLOCKED — Release Integrity Failure`** listing the exact reproducibility diff, missing attestation, or unguarded rollout step.
