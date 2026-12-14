# Mission 10 (`PRISM`) Baseline Verification (`M10-T02`)

**Verification Date:** 2026-12-14  
**Base Commit (`HEAD` == `origin/main`):** `ed333c1584869a1a7bf812d17e1b7dbb4e311ea4`  
**Authenticated GitHub Identity:** `aaryx` (`gh api user --jq .login` verified cleanly; clean working tree)  

---

## 1. Local Baseline Tooling & Suite Measurements

| Check | Command | Observed Result |
|---|---|---|
| Rust Toolchain | `rustc --version; cargo --version; wasm-pack --version` | `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`, `wasm-pack 0.15.1` |
| Node / TypeScript | `node --version; npm --version` | `node v24.14.1`, `npm 11.11.0`, `playwright-core@1.66.0`, `onnxruntime-web@1.31.1` |
| Python Environment | `.\.venv\Scripts\python.exe --version` | `Python 3.14.3` (`c2pa-python 0.39.1`, `cryptography 51.0.1`, `onnxruntime 1.32.0`, `pytest 9.2.0`) |
| Rust Workspace Tests | `cargo test --workspace -q` | **`231` passed, `0` failed, `0` ignored** across all 6 crates |
| Python + Parity Suite | `.\.venv\Scripts\python.exe -m pytest tests -rs -q` | **`599` passed, `0` failed, `0` skipped** (`830` total baseline tests passing) |
| Skill Validation | `python scripts/validate_skills.py --check; python scripts/test_skill_activation.py` | **`71/71` PASS** (`writing-skills` 1 inherited upstream relative-link warning); **`12/12` routing PASS** |
| Cargo Audit & Deny | `cargo audit --deny unsound --deny yanked`; `cargo deny check` | `bans/licenses/sources ok`; `RUSTSEC-2023-0071` (`rsa 0.9.10`), `RUSTSEC-2026-0543` (`chrono`), `RUSTSEC-2024-0370` (`proc-macro-error`) unsuppressed |

## 2. Remote Workflow Provenance Separation

| Workflow | Latest Run & Commit | Status | Honest Disclosure |
|---|---|---|---|
| **CI** | [`49102762560`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49102762560) (`ed333c1`) | **`success`** | Tip commit passed all 4 jobs (`ubuntu-latest`, `windows-latest`, `llvm-cov`, `WASM & Chrome`). |
| **Reproducibility** | [`49102762535`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49102762535) (`ed333c1`) | **`success`** | Tip commit verified SHA-256 dataset manifests, frozen M09 protocol lock, model lockfile, and doc links. |
| **Security** | [`49102762554`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49102762554) (`ed333c1`) | **`failure`** | SBOM, Secret/Boundary Audit, and `cargo deny` pass; `cargo audit` fails intentionally on transitive upstream `rsa 0.9.10`. |
| **Fuzz (Historical Tip)** | [`49100438456`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49100438456) (`b91117e`) | **`success`** | Passed on code commit `b91117e`; later workflow/docs commits `6c184fe` & `ed333c1` skipped path-filtered `fuzz.yml`. Mission 10 will explicitly dispatch `fuzz.yml` on the final release commit. |

## 3. Preserved Historical Research State
- `datasets/pilot/manifest.json`, `datasets/forensics/manifest.json`, `datasets/mission-07/`, `datasets/mission-09/video-corpus-manifest.json`, and `research/methodology/preregistered-video-protocol.json` are unmodified and SHA-256 valid.
