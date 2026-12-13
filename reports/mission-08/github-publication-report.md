# Mission 08 (`FORGEMESH`) GitHub Publication & Remote CI Verification Report (`M08-T26`)

**Repository:** [`https://github.com/aaryx/CRYPTOLENS`](https://github.com/aaryx/CRYPTOLENS)  
**Verified Authenticated Account:** `aaryx`  
**Previous Remote Baseline (`Mission 07`):** [`55b0f50063b66150a209b35ce2824911f832141b`](https://github.com/aaryx/CRYPTOLENS/commit/55b0f50063b66150a209b35ce2824911f832141b)  
**Published Mission 08 Code/Docs Tip:** [`6eae2fe8c1edcf42fad06bec05ecb8d788e2dbf6`](https://github.com/aaryx/CRYPTOLENS/commit/6eae2fe8c1edcf42fad06bec05ecb8d788e2dbf6)  
**Push Method:** Standard non-destructive fast-forward push (`git push origin main`; zero `--force`, zero branch protection bypass)

---

## 1. Published Commit Sequence (Ordered Provenance)

| Order | Short SHA | Commit Message | URL |
|---:|---|---|---|
| 1 | `96d4ae3` | `fix(m07): resolve Linux regression and document dependency advisories` | [`96d4ae3`](https://github.com/aaryx/CRYPTOLENS/commit/96d4ae3) |
| 2 | `b970c90` | `feat(runtime): implement capability-aware local execution scheduler` | [`b970c90`](https://github.com/aaryx/CRYPTOLENS/commit/b970c90) |
| 3 | `e629c09` | `feat(wasm): extend bounded browser verification core` | [`e629c09`](https://github.com/aaryx/CRYPTOLENS/commit/e629c09) |
| 4 | `4b25357` | `feat(webgpu): add validated browser inference providers and fallback` | [`4b25357`](https://github.com/aaryx/CRYPTOLENS/commit/4b25357) |
| 5 | `a20d2ea` | `perf(models): optimize inference and bound runtime memory` | [`a20d2ea`](https://github.com/aaryx/CRYPTOLENS/commit/a20d2ea) |
| 6 | `7e9f919` | `test(runtime): add differential, privacy and adversarial validation` | [`7e9f919`](https://github.com/aaryx/CRYPTOLENS/commit/7e9f919) |
| 7 | `c3e8dcf` | `ci(runtime): enforce browser and reproducibility verification` | [`c3e8dcf`](https://github.com/aaryx/CRYPTOLENS/commit/c3e8dcf) |
| 8 | `6eae2fe` | `docs(m08): publish FORGEMESH architecture and measured research results` | [`6eae2fe`](https://github.com/aaryx/CRYPTOLENS/commit/6eae2fe) |

---

## 2. Remotely Observed GitHub Actions Workflows (`6eae2fe8c1edcf42fad06bec05ecb8d788e2dbf6`)

| Workflow | Run ID & URL | Overall Status | Job Breakdown & Notes |
|---|---|---|---|
| **CI** | [`49091169017`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49091169017) | **`success`** | `Build & Test (ubuntu-latest)`: **`success`** *(fixes Mission 07 `49080165407`)*; `Build & Test (windows-latest)`: **`success`**; `Linux Rust Coverage (llvm-cov)`: **`success`**; `WASM Build, Parity & Browser Security (Ubuntu)`: **`success`** |
| **Fuzz** | [`49091169003`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49091169003) | **`success`** | `Bounded Linux libFuzzer Sweep`: **`success`** |
| **Reproducibility** | [`49091169032`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49091169032) | **`success`** | `Deterministic Corpus, Model Lock & Doc Link Verification`: **`success`** (`0` broken links; all pilot/forensics SHA-256 verified) |
| **Security** | [`49091169028`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49091169028) | **`failure`** *(intentional unsuppressed `cargo-audit`)* | `Repository Secret & Boundary Audit`: **`success`**; `Cargo Deny (Licenses, Bans, Sources)`: **`success`**; `Generate SPDX SBOM`: **`success`**; `Cargo Audit (Unsuppressed Advisories)`: **`failure`** (`RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, `RUSTSEC-2024-0370` openly disclosed with `ignore = []`) |

---

## 3. Excluded Artifacts & Hardware Disclosure

- `.venv/`, `target/`, `web/node_modules/`, `web/vendor/`, `web/dist/`, `experiments/wasm-c2pa-probe/{pkg,pkg-node}/`, `data/raw/`, binary checkpoints (`*.onnx`, `*.safetensors`), and personal files remained completely excluded from Git history (verified locally and by remote `Security` job `Repository Secret & Boundary Audit`).
- Ubuntu CI `WASM Build, Parity & Browser Security (Ubuntu)` confirmed exact native/WASM/Chrome parity, zero external network requests, and `hardware_accelerated_verified == false` on all probed adapters; discrete RTX 3050 hardware WebGPU execution remains honestly classified **`BLOCKED / NOT_VERIFIED`**.
