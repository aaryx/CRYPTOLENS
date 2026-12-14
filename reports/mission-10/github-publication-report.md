# CRYPTOLENS Mission 10 (`PRISM`) GitHub Publication Report

- **Repository:** `https://github.com/aaryx/CRYPTOLENS.git` (`aaryx`, `main` branch, non-destructive fast-forward pushes only)
- **Release Target:** `v0.3.0-preview` (`publish = false`)
- **Mission 10 Scoped Commits:**
  1. [`81707c8`](https://github.com/aaryx/CRYPTOLENS/commit/81707c8) — `feat(m10): add shared cryptolens-engine API, user CLI, and Draft 2020-12 audit schemas`
  2. [`bc5420a`](https://github.com/aaryx/CRYPTOLENS/commit/bc5420a) — `feat(m10): build minimal-permission Chromium MV3 extension, unified workspace, and E2E harness`
  3. [`475962f`](https://github.com/aaryx/CRYPTOLENS/commit/475962f) — `feat(m10): add Python product bridge, TrustMark Q creator pipeline, benchmarks, and release packager`
  4. [`9cd6094`](https://github.com/aaryx/CRYPTOLENS/commit/9cd6094) — `docs(m10): update CI/CD workflows, ADR-006, 19 README diagrams/screenshots, and Mission 10 reports`
  5. [`b9ac25e`](https://github.com/aaryx/CRYPTOLENS/commit/b9ac25e82da56140664f82dfb6ab4b932514de3b) — `fix(m10): normalize Windows and POSIX path separators in sanitize_source_label` *(Verified Code & Fuzz Tip)*

## Remote Workflow Verification on Verified Code & Fuzz Tip (`b9ac25e82da56140664f82dfb6ab4b932514de3b`)

| Workflow | Run ID & Link | Status / Conclusion | Verified Scope Notes |
|---|---|---|---|
| **CI** | [`49337526760`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49337526760) | **`success`** | `Build & Test (ubuntu-latest)`: PASS; `Build & Test (windows-latest)`: PASS; `Linux Rust Coverage (llvm-cov)`: PASS; `WASM Build, Parity & Browser Security (Ubuntu)`: PASS (MV3 `audit:extension`, Chromium E2E, `package_m10_release.py`, WebCodecs/WASM parity) |
| **Reproducibility** | [`49337526512`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49337526512) | **`success`** | Reproducible M07/M09/M10 verification checks |
| **Fuzz** (`workflow_dispatch`) | [`49337526215`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49337526215) | **`success`** | `Bounded Linux libFuzzer Sweep` (`15s` per target across fuzz targets) |
| **Security** | [`49337526682`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49337526682) | **`failure` (Expected Unsuppressed Advisory)** | `Repository Secret & Boundary Audit`: **PASS**; `Cargo Deny (Licenses, Bans, Sources)`: **PASS**; `Generate SPDX SBOM`: **PASS**; `Cargo Audit (Unsuppressed Advisories)`: **FAIL** (`RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, `RUSTSEC-2024-0370` intentionally kept visible) |

## Explicit Publication & Environment Boundaries

- Binary model weights (`models/*.onnx`), local virtualenvs (`.venv/`), `target/`, `node_modules/`, `web/extension-dist/`, `dist/`, and private keys remain excluded from tracked history and verified by remote `Repository Secret & Boundary Audit`.
- Remote macOS build verification and Chrome Web Store submission were not performed (`v0.3.0-preview` unpacks locally from source or Gitignored staged zip).
