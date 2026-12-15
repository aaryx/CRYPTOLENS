# Mission 12 (`ATLAS`) — Final Baseline & Historical Provenance Verification (`M12-T02`)

- **Verification Timestamp (UTC):** `2026-12-15T06:04:08Z`
- **Local `HEAD` & Remote `origin/main`:** `eaa31d73ffd9b9169bbb19086377bed08c63f3c7` (clean working tree; final Mission 11 code tip `2c86fd201d95f15e435de38f58217131998770c5`)
- **Authenticated GitHub Identity:** `aaryx` (`https://github.com/aaryx/CRYPTOLENS.git`)
- **Host Platform:** Windows 11 Home Single Language (`7.34 GiB` RAM, Ryzen 5 5600H, NVIDIA GeForce RTX 3050 Laptop GPU `4096 MiB` / Driver `610.91`)

## 1. Local Baseline Toolchains & Direct Test Reproduction (`eaa31d7`)

| Check / Tool | Measured Baseline Output | Status |
|---|---|---|
| **Rust Toolchain** | `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)` | **VERIFIED** |
| **Python / Node** | Python `3.14.3` (`.venv`, `scipy 1.18.1`, `numpy 2.5.5`, `matplotlib 3.11.2`, `onnxruntime 1.32.0`), `node v24.14.1` | **VERIFIED** |
| **LaTeX Compiler (`pdflatex`/`xelatex`/`tectonic`)** | `NOT_FOUND` on initial baseline PATH (checked prior to Phase L manuscript work) | **DOCUMENTED_GAP** |
| **`cargo fmt --all -- --check`** | Exit `0` (clean) | **PASS** |
| **`cargo clippy --workspace --all-targets -- -D warnings`** | Exit `0` (zero warnings across workspace) | **PASS** |
| **`cargo test --workspace -- --test-threads=1`** | **`250` passed, `0` failed, `0` ignored** across all 8 workspace crates | **PASS** |
| **`pytest -q` (full repo discovery)** | **`613` passed, `0` failed, `0` skipped** (`1` PIL DecompressionBomb test warning intentionally asserted by `test_forensic_preprocessing_tdd.py`) | **PASS** |
| **`scripts/validate_skills.py --check`** | **`71 / 71` PASS** (`1` inherited upstream link warning in `writing-skills`) | **PASS** |
| **`scripts/test_skill_activation.py`** | **`12 / 12` routing scenarios PASS** | **PASS** |
| **`cargo deny check licenses bans sources`** | Exit `0` (`bans ok, licenses ok, sources ok`) | **PASS** |
| **`cargo audit --json`** | Exit `0` (audit CLI) reporting **`1` vulnerability (`RUSTSEC-2023-0071`, `rsa 0.9.10`) + `2` unmaintained (`RUSTSEC-2026-0543` `chrono 0.4.45`, `RUSTSEC-2024-0370` `proc-macro-error 1.0.4`)** | **DISCLOSED_UNSUPPRESSED** |

*(Note on `609` vs `613` pytest discrepancy: `README.md` reported `609` tests under `tests/`, whereas default root `pytest` discovery executes both `tests/` and nested module tests cleanly without skipping any tests.)*

## 2. Remote GitHub Actions Baseline Verification (`eaa31d7` & `2c86fd2`)

| Workflow | Trigger Commit | Run ID | Conclusion | Breakdown |
|---|---|---|---|---|
| **CI** | `eaa31d73ffd9` (doc push) | [`49473459188`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49473459188) | **`success`** | `10m56s` across Linux, Windows, macOS smoke, `llvm-cov`, browser/WASM |
| **Reproducibility** | `eaa31d73ffd9` | [`49473459212`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49473459212) | **`success`** | `18s` frozen artifact verification |
| **Security** | `eaa31d73ffd9` | [`49473459277`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49473459277) | **`failure`** *(intentional)* | `SPDX SBOM`: `success`; `Cargo Deny`: `success`; `Secret & Boundary Audit`: `success`; `Cargo Audit`: **`failure`** (unsuppressed RustSec) |
| **Fuzz (`9` targets)** | `2c86fd201d95` (M11 code tip) | [`49471547706`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49471547706) | **`success`** | 15s Linux `libFuzzer` bounded sweep |

## 3. Historical Artifacts, Checksums & Scientific Locks Verified Intact

| Historical Artifact | Verified SHA-256 Digest | Match Status |
|---|---|---|
| `models/trustmark/encoder_Q.onnx` | `sha256:19b3d1b25836130ffd78775a8f61539f993375d1823ef0e59ba5b8dffb4f892d` | **EXACT MATCH** (`models/model-lock.json`) |
| `models/trustmark/decoder_Q.onnx` | `sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df` | **EXACT MATCH** (`models/model-lock.json`) |
| `models/forensics/trufor_research_v1.onnx` (`RESEARCH-ONLY`) | `sha256:ac7f4803fcb3c61638f493dddfdf1f35f04b2537f790c02c9dc76807701f02ad` | **EXACT MATCH** (`models/model-lock.json`) |
| `models/forensics/safire_encoder_v1.onnx` | `sha256:d97f6daa018e04cee6a93caaeec784fe67f6b46c98d3f7c0cb7c3c87eff62e93` | **EXACT MATCH** (`models/model-lock.json`) |
| `models/forensics/safire_decoder_v1.onnx` | `sha256:8a65d08de901f0f0297082b3913eaa5061d739a4b92fab6ad39e15751be82f8b` | **EXACT MATCH** (`models/model-lock.json`) |
| `experiments/mission-07/results/sealed_predictions_v1.jsonl` | `sha256:ce1337100509bbdab836ef60a11aa59a9f445bd87eb494f2a6bc955e3c0f0d5c` | **EXACT MATCH** (`sealed_predictions_v1.lock.json`) |
| `experiments/mission-07/results/hypothesis_results.json` | `sha256:aed8d50c6742cdf72ff66c73b9dbdee2f4e50e44a194eb85b4b04c308aab0afd` | **EXACT MATCH** (LF frozen file intact) |
| `research/methodology/preregistered-video-protocol.json` | `sha256:14c20ca299501f38118f12696dacb6f1fd20eb660510491dc6d1dbc5b3844e7e` | **EXACT MATCH** |
| `experiments/mission-09/results/sealed_confirmatory_video_predictions_v1.lock.json` | `sha256:12169ede5c82e143365c062fc35c52d8fe86fd100f34fce421d3ac08d4cf1e8e` | **EXACT MATCH** |

## 4. Reproducibility Taxonomy Adopted for Mission 12
- **Source Reproducibility:** Identical deterministic behavior when re-executed from pinned source commits + locked dependency manifests (`Cargo.lock`, `requirements-ci.txt`, `web/package-lock.json`) under documented environment controls.
- **Scientific Reproducibility:** Re-derivation of identical hypothesis-test statistics, confidence intervals, confusion matrices, and scientific conclusions from locked sealed predictions or disjoint external corpora under identical protocols.
- **Bit-for-Bit Binary Reproducibility:** Exact byte-level match of compiled `.exe`/`.wasm` artifacts (`not claimed across arbitrary hosts` due to host Windows/Linux toolchain timestamps & paths; enforced inside `SHA256SUMS.txt` per built release package rather than cross-OS binary equality).
