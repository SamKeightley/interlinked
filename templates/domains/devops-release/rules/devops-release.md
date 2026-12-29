---
description: CI/CD, container hardening, supply-chain security, DORA delivery checks (small batches, lead time, change-fail rate), dependency upgrades, and SemVer release hygiene.
---

# DevOps, Containers & Release Standards

- **Skip:** Local README-only or comment-only diffs that do not change CI, build, containers, dependencies, release, or rollout machinery.
- **Hardened containers:** Multi-stage builds; pin base images by version (digest in production); non-root `USER`; `.dockerignore`; no build toolchains in runtime images.
- **Least-privilege, SHA-pinned CI:** Pin third-party Actions to full 40-character SHAs; minimal `permissions:` (default `contents: read`); never interpolate untrusted PR titles/bodies into `run:` shells.
- **Dependency vetting:** Before adding a package, verify maintenance, license, transitive footprint, and zero high/critical CVEs. Prefer stdlib for `<50–100` line utilities. Commit lockfiles. Use `dependency-upgrade` for bumps.
- **DORA delivery checks (decidable):**
  - **Small batches:** Prefer PRs `<= 400` changed lines and one deployable intent. A batch that mixes unrelated features, upgrades, and refactors fails the check unless split.
  - **Lead time:** Measure commit-to-production (or merge-to-release) duration for the change; a pipeline that cannot report lead time fails the delivery check.
  - **Change-fail rate:** Track deploys that need rollback, hotfix, or incident. A rising change-fail rate blocks risky promotion until the failing class is guarded.
  - Deployment frequency is an outcome of small batches + green change-fail rate, not a reason to skip gates.
- **SemVer, reproducibility, SLSA & safe self-updates:** `MAJOR.MINOR.PATCH`; Conventional Commit changelogs; bit-for-bit reproducible builds; CycloneDX/SPDX SBOM; signed SLSA provenance. Self-updaters verify signatures/hashes, trial-health-check, swap atomically, and roll back on failed self-check.
- **Release-note fragments:** Per-PR fragments under `release_notes/{breaking,added,changed,fixed}/` with inline `## Migration` steps.
- **Self-excluding CI greppers:** Banned-token greps must not match themselves (`tod[o]!|FIXM[E]`). Refuse automated self-updates while user/agent work is running.
- **CI fork `pwn-request` quarantine & 4-gate post-deploy promotion:** Never check out or execute untrusted fork PR head code (`github.event.pull_request.head.sha` / `head.ref`, build scripts, test runners, or package hooks) inside privileged `pull_request_target` or `workflow_run` workflows carrying write `GITHUB_TOKEN` scopes, cloud OIDC roles, or secrets. Default automated delivery pipelines to isolated **preview / staging deployments** prior to production promotion, and gate production promotion (with automated rollback on breach) across **4 post-deploy signals**: **(1) deep health probe**, **(2) structured error-rate (`5xx`/exception) delta**, **(3) latency `p99` budget**, and **(4) synthetic end-to-end canary transaction**.
- **Verify-and-capture digest binding & consumer-side restart-survival gates:** Bind proven-good build, container, bundle, and config artifacts immediately upon verification to immutable `@sha256` / 40-character commit digests recorded off-box in signed release manifests—forbidding mutable tag or branch re-resolution between staging verification and production rollout. Verify service, secret, and configuration deployments *across an explicit reload/restart* at the live **consuming endpoint** (asserting effective runtime behavior, active config digest, and cold-restart persistence) rather than trusting rollout CLI/orchestrator exit code `0`, in-memory hot patches, or control-plane `Applied` status alone.

## Kill-List
- `:latest` runtime images, floating Action tags, `permissions: write-all`.
- Mega-batches that hide lead time or mix unrelated intents.
- Promoting a release while change-fail rate is rising and unguarded.
- Checking out or executing untrusted fork `head.sha` code inside `pull_request_target` / `workflow_run` with secrets or write permissions, or promoting directly to production without preview isolation and the 4 post-deploy health/error/p99/canary gates.
- Re-resolving mutable tags between verification and deploy instead of off-box `@sha256` / 40-char commit digest binding, or declaring a config/service rollout complete on CLI exit code `0` without verifying reload/restart survival at the live consuming endpoint.
