# Ring-2 Outer Workspace (`AGPL-3.0-only`)

`ring2/` is a separate outer Cargo workspace licensed under **`AGPL-3.0-only`**. It houses copyleft-compatible shell, UI, and third-party integration crates that sit strictly outside the Ring-1 (`Apache-2.0`) root workspace.

## Unidirectional Dependency Boundary

```text
ring2/*  (AGPL-3.0-only)  --->  crates/*  (Ring-1, Apache-2.0)
crates/* (Ring-1)         -X->  ring2/*   (FORBIDDEN)
```

- **Allowed:** Crates in `ring2/crates/*` may depend on Ring-1 crates in `../crates/*` via relative path dependencies (for example, `interlinked-core = { path = "../../../crates/interlinked-core" }`).
- **Forbidden:** No crate in the root `crates/` workspace may ever depend on, import, or re-export anything from `ring2/`. This preserves Ring-1's clean `Apache-2.0` licensing and unilateral relicensing firewall.

## License Policy (`ring2/deny.toml`)

- **Permitted:** `AGPL-3.0-only`, `GPL-3.0-or-later`, `LGPL-2.1-or-later`, `MPL-2.0`, `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `CC0-1.0`.
- **Explicitly Denied:** `FSL-1.1-MIT`, `EPL-2.0`, `GPL-3.0-only` (e.g., `qtwayland`), proprietary licenses (`ArtCraft License (WIP)` / `artcraft-services`), and unlicensed repositories (`artcraftx`).

## Third-Party Quarantine (`ring2/third_party/`)

Any vendored or forked third-party crate placed under `ring2/third_party/<crate-name>/` **must** include a `PROVENANCE.toml` manifest documenting upstream source, commit/version, SPDX license, audit date, and local modifications. See [`third_party/README.md`](./third_party/README.md) for the mandatory `PROVENANCE.toml` schema.

## Ring-C Out-of-Process Helper Boundary

Components that require process isolation for license separation, crash/memory containment, or patent-encumbered media/CAD codecs **must not** be linked in-process into Ring-1 or the main Ring-2 shell binary. Instead, run them behind the **Ring-C out-of-process helper boundary** over a versioned IPC channel (following the `effectcraft-helper-host` / `craft-dwg` pattern):

- `MPL-2.0` file-level copyleft parsers and decoders such as `acadrust` (DWG/DXF via `craft-dwg`) and `symphonia` (audio decoding) when isolated from the core address space.
- `FFmpeg` and patent-encumbered audio/video codecs (e.g., H.264/HEVC/AAC).
- Native binary plugin hosts such as OpenFX (`effectcraft-helper-host`), keeping arbitrary third-party native shared libraries outside the main application process.
