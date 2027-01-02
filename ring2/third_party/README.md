# `ring2/third_party/` — Third-Party Crate Quarantine

This directory quarantines vendored or forked third-party crates permitted under the Ring-2 `AGPL-3.0-only` license policy (`ring2/deny.toml`).

## Unidirectional & Licensing Rules

- Every crate in `ring2/third_party/` is part of the outer Ring-2 boundary (`AGPL-3.0-only` workspace).
- Ring-1 crates in `crates/` must **never** depend on any crate in `ring2/third_party/`.
- Crates under `FSL-1.1-MIT`, `EPL-2.0`, `GPL-3.0-only` (e.g., `qtwayland`), proprietary licenses (`ArtCraft License (WIP)` / `artcraft-services`), or unlicensed repositories (`artcraftx`) are strictly prohibited.

## Mandatory `PROVENANCE.toml` Quarantine Schema

Every subdirectory `ring2/third_party/<crate-name>/` **must** contain a `PROVENANCE.toml` file alongside its `Cargo.toml` with the following fields:

```toml
schema_version = "1.0"

[crate]
name = "<crate-name>"
version = "<semver-or-upstream-tag>"
spdx_license = "<SPDX-expression-allowed-by-ring2-deny-toml>"
copyright_holders = ["<Upstream Author / Organization>"]

[upstream]
repository = "https://github.com/<org>/<repo>"
commit = "<40-char-git-sha>"
fetched_at = "YYYY-MM-DD"
source_archive_sha256 = "<hex-sha256>"

[quarantine]
ring = "ring2" # or "ring-c-helper" for out-of-process helper binaries
audit_status = "approved" # "pending" | "approved" | "rejected"
audited_by = "<reviewer>"
audited_at = "YYYY-MM-DD"
reason = "<concise justification for vendoring or forking>"
local_patches = [
    # List any local patch files or behavioral deltas from upstream.
]
```

## Ring-C Out-of-Process Helper Boundary

Do **not** link native binary plugin ecosystems or patent-encumbered / heavy-parser codecs directly into the main Ring-2 shell process. Isolate them as Ring-C out-of-process helpers communicating over bounded IPC (following the `effectcraft-helper-host` / `craft-dwg` pattern):

- **CAD / Media Parsers (`MPL-2.0`):** `acadrust` (`craft-dwg` helper) and `symphonia`.
- **Media / Patent-Encumbered Codecs:** `FFmpeg` and commercial/patent-encumbered codec pipelines.
- **Native Plugin Hosts:** OpenFX and similar `dlopen`-based plugin hosts (`effectcraft-helper-host`), keeping third-party native code out of the Ring-1 and Ring-2 shell address spaces.
