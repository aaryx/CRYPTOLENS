# CRYPTOLENS Mission 01 — Adversarial & Property-Based Testing Report (`M01-T11`)

**Scope:** `src/cryptolens_ref/`, `tests/test_adversarial_and_bounds.py`, `tests/test_pbt_and_coverage.py`, `tests/test_integration_corpus_and_schema.py`  
**Primary Skills Used:** `cryptolens-adversarial-testing`, `property-based-testing`, `cryptolens-media-parser-security`, `verification-before-completion`

## 1. Adversarial Coverage Matrix

| Adversarial Family | Cases Tested | Key Verified Behaviors |
|---|---|---|
| **Malformed Metadata & IDs** | Empty/overlength `evidence_id`, `evidence_source`, `claim_type`, `asset_id` non-`sha256:`, blank `limitations`, malformed `supporting_artifact_hashes`, JSON injection of extra fields | Fail-closed `ValueError` or `jsonschema.ValidationError`; zero silent coercion. |
| **Numerical & NaN Attacks** | `NaN`, `+Inf`, `-Inf`, `-0.01`, `1.01`, Python `bool` (`True`) passed as unit float, `NaN` in `canonical_json` | Rejected unconditionally at `CalibrationInfo.__post_init__` and `json.dumps(..., allow_nan=False)`. |
| **Resource & Decompression Bombs** | `file_bytes <= 0`, `file_bytes > 64 MiB`, `width <= 0`, `height <= 0`, `100,000 x 100,000` PNG IHDR (`C2PA-13`), below-min dimension (`32x128`), `bool` spoofing `int` | `validate_media_bounds` returns explicit `FAILED_*` / `DEGRADED_*` states or `TypeError` before decode allocation. |
| **Cryptographic & Trust Spoofing** | Valid math + `UNTRUSTED`/`REVOKED`/`EXPIRED`/`UNKNOWN`/`SELF_ASSERTED`, valid crypto without trust record, `offline_strict` rejecting `network_egress_allowed=True`, `TRUSTED_VERIFIED` without `revocation_checked=True` | Never yields `VERIFIED_PROVENANCE` on untrusted/revoked/expired signers; never upgrades offline unchecked to checked. |
| **Evidence Conflicts & Dilution** | `CF-01` (human C2PA vs AI watermark), `CF-02` (broken crypto vs clean passive/wm), `CF-03` (valid crypto vs passive anomaly), `CF-04` (broken spatial vs clean passive), `CF-06` (conflicting passive & spatial detectors) | Conflicts preserved on separate axes (`conflicts[]`), never averaged into scalar scores. |
| **Spatial Proof Abuse** | `ROOT_ONLY` proof carrying localized `tile_coords` | Rejected at construction (`ValueError`); `ROOT_ONLY` `INVALID` maps strictly to `ROOT_ONLY_BROKEN_UNLOCALIZABLE`. |
| **High-FPR Watermark & Operational Failure** | Watermark with `empirical_fpr=0.04 > 1e-3`, `OPERATIONAL_STATE` `FAILED`/`UNSUPPORTED`, `PASSIVE` `INDETERMINATE` | High-FPR watermark rejected; operational failures yield `ANALYSIS_FAILED`/`UNSUPPORTED_ASSET` + abstention. |
| **Real Feasibility Parity** | All 13 real `c2pa-python 0.39.1` / `c2patool 0.29.0` fixtures (`C2PA-01..C2PA-13`) + `spatial_results.json` + 48 synthetic pilot assets (`sha256` + bounds + split isolation) | 100% pass schema validation (`verification-report.v1.schema.json`). |

## 2. Property-Based Testing Discovery (`Hypothesis 6.170.32`)

Hypothesis executed `120` multi-record invariant scenarios (`test_pbt_reconciliation_global_invariants`), `80` arbitrary permutation pairs (`test_pbt_permutation_invariance_arbitrary_sets`), and `80` integer bounds vectors (`test_pbt_media_bounds_never_crashes`).

- **Genuine Defect Caught by PBT (`_eval_spatial`):** On the first Hypothesis run, PBT synthesized `[(SPATIAL_INTEGRITY_PROOF, INVALID), (SPATIAL_INTEGRITY_PROOF, UNAVAILABLE)]`. In the initial implementation, `_eval_spatial` checked `FAILED`/`UNAVAILABLE` *before* `INVALID`, allowing an unavailable secondary spatial proof to mask a proven `INVALID` spatial tamper (`INV-03` violation).
- **Fix Applied & Verified:** Reordered `_eval_spatial` in `src/cryptolens_ref/reconciliation.py` so cryptographic `INVALID` spatial proofs take precedence over `FAILED`/`UNAVAILABLE`, matching `evaluate_provenance_axes`. Added an explicit regression unit test (`test_pbt_and_coverage.py`).

## 3. Suite Metrics

- **Pytest total:** `100 passed` in `1.65s` (zero failures, zero skipped assertions).
- **Statement coverage (`pytest-cov` / `coverage 7.18.0`):** `442 / 442` statements (`100%`) across all 8 modules of `src/cryptolens_ref/`.
