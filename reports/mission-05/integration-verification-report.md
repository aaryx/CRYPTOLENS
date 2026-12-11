# CRYPTOLENS Mission 05: Four-Signal Integration Verification Report (`M05-T14`, `M05-T17`)

**Integrated Subsystems:**
1. `cryptolens-provenance` + `cryptolens-policy` (C2PA & Offline PKI, `M02`)
2. `cryptolens-spatial` (Authenticated Spatial Merkle Commitments, `M03`)
3. `cryptolens_ref.watermark` (`TrustMark Q` + Offline Registry, `M04`)
4. `cryptolens_ref.forensics` (`FORENSIC_CANON_V1`, Classical Baselines, `TruFor` & `SAFIRE` ONNX, Calibration/Reliability, `M05`)

---

## 1. Cross-Language Reconciliation Differential Parity (`tests/differential/`)

Executed all **54** Python <-> compiled Rust CLI (`target/release/cryptolens-fixtures.exe reconcile-json`) differential tests across 4 parity modules:
- `test_rust_python_differential.py`: `18` C2PA/Trust/Evidence baseline cases (`100%` parity)
- `test_spatial_parity.py`: `7` Spatial Merkle cases (`100%` parity)
- `test_watermark_policy_parity.py`: `14` Watermark soft-binding cases (`100%` parity)
- `test_four_signal_policy_parity.py`: **`15` full Four-Signal (`C2PA + Spatial + Watermark + Passive`) cases (`100%` parity on `primary_summary`, `summary_labels`, `axes`, `abstention`, and `conflict_code` order!)**

Key verified Mission 05 reconciliation invariants:
- **`CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY`**: Triggered in both Python (`reconciliation.py`) and Rust (`reconcile.rs`) when `ALL_TILES_INTACT` holds while passive forensics reports `ELEVATED_ANOMALY_CALIBRATED` (e.g., stripped C2PA manifest with verified Merkle reference tiles + passive false positive).
- **`CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE`**: Prevents clean passive predictions from erasing `CURRENT_ASSET_BINDING_MISMATCH` recovered from watermark provenance lookups.
- **`localization_status == "PASSIVE_ANOMALY_OBSERVED"` Handling**: Preserves localized passive region detections inside `_eval_passive`/`eval_passive` even when global scalar scores fall near/below threshold, while allowing cryptographic integrity failures (`INVALID_BINDING`, `SPATIAL_VIOLATION_LOCALIZED`) and operational failures (`ANALYSIS_FAILED`) to strictly dominate `primary_summary` (`precedence` verified by `t04`, `t05`, `t09`, and `M05-PY-31`).

---

## 2. Rust Workspace Four-Signal Tests (`crates/cryptolens-policy/tests/four_signal_reconciliation_tests.rs`)

Added **14** native Rust tests (`t01..t14`, including `proptest` permutation invariance over random passive scores `[0, 1]` and list rotations), ALL passing cleanly under strict `-D warnings` Clippy.
