# CRYPTOLENS Conflict & Discrepancy Taxonomy v2 (`M06-T06`)

**Primary Skills:** `cryptolens-evidence-fusion`, `scientific-critical-thinking`, `cryptolens-research-integrity`

## 1. Taxonomy Re-Classification of `CF-01` through `CF-09`

Mission 05 grouped every cross-signal tension under a flat `conflicts[]` array. Mission 06 resolves ambiguous semantics by assigning every `CF-01`..`CF-09` finding (plus trust/operational findings) to a precise **Discrepancy Class**:

| Rule Code | Participating Signals | v2 Discrepancy Class | Logical Contradiction? | Epistemic Interpretation |
|---|---|---|---|---|
| `CF-01_INTEGRITY_CLASH_C2PA_HUMAN_VS_AI_WATERMARK` | Trusted C2PA `digitalCapture` vs. calibrated AI watermark | `FORMAL_CONTRADICTION` | **Yes** | Mutually incompatible origin assertions (`Nemecek2026AuthenticatedContradictions`). |
| `CF-02_CRYPTO_BROKEN_VS_CLEAN_PASSIVE_OR_WM` | Broken C2PA hard binding vs. clean passive / valid watermark | `CROSS_SIGNAL_DISCREPANCY` | No (Tier Mismatch) | Heuristic cleanliness never repairs cryptographic tampering; preserve `INVALID_PROVENANCE`. |
| `CF-03_CRYPTO_INTACT_VS_PASSIVE_ANOMALY` | Trusted intact C2PA vs. elevated passive forensic score | `SCOPE_DIFFERENCE_NON_CONTRADICTORY` | **No** | An image signed *after* editing—or edited subtly within benign camera/JPEG tolerance—remains validly signed while statistically unusual (`16.7%–41.7%` Benign-Edit FPR). |
| `CF-04_SPATIAL_VIOLATION_VS_CLEAN_PASSIVE` | Spatial Merkle mismatch vs. low passive anomaly | `CROSS_SIGNAL_DISCREPANCY` | No (Detector Miss) | Passive blur/evasion or zero-noise splice missed an exact cryptographic tile difference. |
| `CF-05_WATERMARK_RECOVERED_VS_CRYPTO_INVALID` | Valid watermark recovery vs. invalid current manifest | `CROSS_SIGNAL_DISCREPANCY` | No (Binding Mismatch) | Soft locator persists despite invalid metadata/bytes; current bytes fail hard check. |
| `CF-06_CONFLICTING_PASSIVE_DETECTORS` | Calibrated passive detector A (`LOW`) vs. detector B (`ELEVATED`) | `CROSS_SIGNAL_DISCREPANCY` | No (Heuristic Variance) | Feature-family disagreement (e.g., copy-move ORB clean vs. TruFor splice anomaly). |
| `CF-07_WATERMARK_RECOVERED_VS_SPATIAL_MODIFIED` | Valid recovered watermark locator vs. broken spatial Merkle tiles | `FORMAL_CONTRADICTION` (Transplant / Divergence) | **Yes** (Asset Identity) | Candidate carries an intact provenance watermark yet differs spatially from the resolved reference image. |
| `CF-08_SPATIAL_INTACT_VS_PASSIVE_ANOMALY` | `spatial == ALL_TILES_INTACT` vs. elevated passive anomaly | **`SCOPE_DIFFERENCE_NON_CONTRADICTORY`** | **No** | Spatial proof compares candidate vs. reference root; it does **not** prove the reference itself lacked pre-commitment edits or benign JPEG artifacts. Refactored from naive "conflict" into scope discrepancy while preserving all observations. |
| `CF-09_WATERMARK_BINDING_MISMATCH_VS_CLEAN_PASSIVE` | `SEC-M05-01` failed soft-binding vs. low passive anomaly | `CROSS_SIGNAL_DISCREPANCY` | No (Binding Override Guard) | Visually clean pixels do not validate an unbound or mis-labeled local registry record. |
| `OP-01_CYCLIC_OR_MISSING_DEPENDENCY` | Cyclic, dangling, or cross-asset dependency edge (`M06-T04`) | `OPERATIONAL_INCONSISTENCY` | No | Rejects dependency inflation and marks dependent claim chain degraded. |
| `TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH` | Valid `COSE_Sign1` + untrusted / revoked / expired PKI | `TRUST_POLICY_VIOLATION` | No | Math passes relative to key; trust anchor policy rejects signer authority. |

## 2. Backward Compatibility with `v1` Reports

- Legacy `v1` reports retain `conflicts[]` (so all Mission 01–05 Rust and Python regression suites remain intact), while **v2 reconciliation reports** split `discrepancies[]` clearly by `discrepancy_class` and `is_logical_contradiction: bool`, preventing benign scope differences (`CF-03`, `CF-08`) from masquerading as logical contradictions.
