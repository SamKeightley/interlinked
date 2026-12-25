---
name: cicd-and-build-hardening
description: >-
  Hardens CI/CD workflows and local developer setups for one-command cold-clone
  onboarding, pinned hermetic toolchains, SHA-pinned Actions, sub-60s DAG CI
  feedback, flake quarantine, and OIDC zero-static-secret pipelines. Use when editing CI.
---

# CI/CD & Build Pipeline Hardening

## Trigger & Scope
Run when creating or modifying CI workflows (GitHub Actions/GitLab/Buildkite), build scripts, Makefiles/Justfiles, devcontainers, toolchains, or test runners.

## Deterministic Pre-Flight
- Inspect workflow YAML files, toolchain version pins (`rust-toolchain.toml`, `.nvmrc`, `mise.toml`, `pyproject.toml`, Docker digests), and repo lockfiles.
- Measure current critical-path CI wall-clock time, cache hit behavior, and recent test flake rate from CI history or local runs.

## Protocol
1. **One-Command Cold Clone:** Verify a clean clone builds and passes fast checks with one documented command (e.g., `make check` / `just verify`) without undocumented global installs, manual `.env` hand-editing, or host-state assumptions.
2. **Hermetic Toolchains & SHA-Pinned Actions:** Pin every compiler/runtime/container by exact version or digest, commit lockfiles strictly (`--frozen`/`--locked`), pin every third-party CI Action to a full 40-char commit SHA with version comment, and declare explicit minimal `permissions:` (`contents: read` default).
3. **Sub-60s DAG-Parallel Fast Feedback:** Split CI into a parallel DAG where lint, typecheck, and affected unit tests finish in `<60s` using content-addressed caching; push slow integration/e2e/fuzz tiers to parallel or merge-queue stages without blocking fast signal.
4. **Anti-Flake Stress Quarantine:** Never mask flakes with blind `retries: 3`; reproduce suspected flaky tests by running them `N`× (e.g., 50–100×) under concurrent CPU/IO load, isolate nondeterminism (wall-clock, port collisions, shared state, unseeded RNG), or quarantine with a tracked issue and deadline.
5. **OIDC Zero-Long-Lived Secrets:** Replace static cloud/registry API keys with short-lived OIDC workload identity federation (`id-token: write` scoped strictly to the deploy job) and forbid untrusted PR metadata interpolation inside `run:` shell blocks.

## Kill-List
- Floating Action tags (`@v4`, `@main`), `permissions: write-all`, or `${{ github.event.pull_request.title }}` interpolated directly into shell scripts.
- Static long-lived cloud/registry keys where OIDC federation is available, or unpinned `curl | sh` installers in CI.
- Serial monolithic CI jobs exceeding 60s for fast lint/unit feedback, or blind retry wrappers hiding non-deterministic tests.

## Oracle / Self-Disproof
- **Cold-Clone Verification:** Execute the single setup/verify command inside a clean worktree or fresh container with empty local caches and assert exit code `0`.
- **Flake Stress Proof:** Run modified or suspect test targets `N`× under parallel load (`--count=50` / loop) and assert `0` intermittent failures; audit workflow YAML to prove zero unpinned Actions, zero static deploy tokens, and zero shell-injection expressions.

## Hard Verdict
- If cold-clone, SHA/toolchain pinning, sub-60s fast DAG budget, flake stress check, and OIDC/least-privilege audit all pass, issue **`PASS — CI/CD & Build Hardened`**.
- Otherwise issue **`BLOCKED — Pipeline Hardening Defect`** citing exact unpinned refs, injection vectors, timing breaches, or flakes.
