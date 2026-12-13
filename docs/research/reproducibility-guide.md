# CRYPTOLENS — Standalone Reproducibility Guide (`M07-T15`)

All Mission 07 confirmatory experiments, power analyses, statistical tests, and figures reproduce cleanly offline on CPU (`Windows 11` / `Linux`) from deterministic seeds and pinned SHA-256 artifacts without uploading third-party media to GitHub.

---

## 1. Prerequisites & Verification

1. Verify Python dependencies (`.venv\Scripts\python.exe`), compiled Rust release binary (`target/release/cryptolens-fixtures.exe`), and verified ONNX model artifacts:
   ```powershell
   cargo build --release -p cryptolens-fixtures
   .venv\Scripts\python.exe scripts\acquire_watermark_models.py --verify-only
   .venv\Scripts\python.exe scripts\acquire_forensic_models.py --verify-only
   .venv\Scripts\python.exe scripts\validate_skills.py --check
   ```
2. Verify frozen M07 config and M06 LOO-CV calibration SHA-256 integrity:
   - Calibration file: `experiments/forensics-benchmark/frozen_calibration_m06_v2.json` (`sha256:2ad5adb8a1dbd11c0dfc9cb078074ef92fa367caed6487df1814a4ee61a28ee8` embedded)
   - Protocol lock: `experiments/mission-07/config/frozen_protocol.json`

---

## 2. Step-by-Step Mission 07 Reproduction Pipeline

| Stage | Command | Output Artifacts |
|---|---|---|
| **1. Power Verification** | `.venv\Scripts\python.exe experiments\mission-07\power-analysis\verify_power.py` | `power_verification.json`, `power_curves.png` |
| **2. Acquire Licensed Corpus (`data/raw/`)** | `.venv\Scripts\python.exe -u scripts\acquire_m07_datasets.py` | `datasets/mission-07/dataset-manifest.json` + local `data/raw/` |
| **3. Fairness Probes (`M07-T07`)** | `.venv\Scripts\python.exe experiments\mission-07\analysis\audit_baseline_fairness.py` | Baseline probe verification |
| **4. Build `1,140`-Asset Cohort & Seal Predictions** | `.venv\Scripts\python.exe -u experiments\mission-07\runners\run_m07_e2e_cohort.py` | `sealed_predictions_v1.jsonl` + `.lock.json` |
| **5. Confirmatory Holm Stats & Ablations** | `.venv\Scripts\python.exe -u experiments\mission-07\analysis\run_confirmatory_stats.py` | `hypothesis_results.json`, `confirmatory_ablation_results.json`, Figures `1`–`3` |
| **6. Adversarial Sweep + Neural Localization** | `.venv\Scripts\python.exe -u experiments\mission-07\runners\run_m07_adversarial_and_neural.py` | `adversarial_sweep_results.json`, `c2pa_official_fixtures_results.json`, `neural_localization_results.json` |
| **7. Offline Privacy & Process RSS Audit** | `.venv\Scripts\python.exe experiments\mission-07\analysis\run_privacy_and_cost_audit.py` | `privacy_and_cost_results.json`, Figures `4`–`5` |
| **8. Tests + Security Mutation Gate** | `.venv\Scripts\python.exe -m pytest tests -q` & `.venv\Scripts\python.exe scripts\run_m07_mutation_campaign.py` | `benchmark-mutation-results.json` (`18/18` expected kills) |

---

## 3. Reproducibility & Research Ethics Guardrails

- **Never** redistribute `data/raw/` external research samples (`grip-unina/TruFor`) or binary `.onnx` weights on GitHub (`.gitignore` enforced).
- **Never** re-tune `passive_suspicion_threshold = 0.61` or `trustmark_logit_margin_threshold = 5.794` on Mission 07 held-out data.
- **Never** omit `Coverage` or exact Clopper–Pearson bounds when presenting `0`-event cells.
