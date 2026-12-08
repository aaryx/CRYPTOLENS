# CRYPTOLENS Experimental Design Proposal

## 1. Cohort Separation (No Apples-to-Oranges Conflation)

Evaluation datasets and fixtures are partitioned into **three mutually explicit assumption cohorts**:

1. **Cohort C1 — Signed-Reference Media** (C2PA fixtures, authorized self-captured assets signed with isolated `.test` keys, optional tile Merkle references): Tests cryptographic manifest integrity, PKI/offline trust policy, exclusion-range attacks, metadata stripping, and spatial reference verification.
2. **Cohort C2 — Proactive Watermarked Media** (Assets embedded with MIT/Apache-2.0 watermarks such as TrustMark, Watermark Anything, VideoSeal, LIDMark + matched unwatermarked negative controls): Tests BER, TPR@FPR=1e-4, removal/regeneration, and watermark transplantation.
3. **Cohort C3 — Unauthenticated Wild / Legacy Media** (Authorized self-captured negatives + CASIA/Columbia/CoMoFoD/CocoGlide research splits strictly separated by source ID): Tests passive tamper localization, benign computational-photography false positives, calibration (ECE), and selective abstention.

Cross-layer **Integrity Clash** fixtures (`C1 + C2` and `C1 + C3`) combine valid C2PA metadata with conflicting AI watermarks or localized passive splices (extending `Nemecek2026AuthenticatedContradictions`).

---

## 2. Perturbation & Adversarial Matrix

| Attack / Transform ID | Category | Parameter Sweep | Expected Ground-Truth Label |
|---|---|---|---|
| `T0-Clean` | Baseline unmodified | Original container | Authentic / Intact |
| `T1-Benign-JPEG` | Benign recompression | Quality `95, 80, 60, 40` | Benign Edited (Non-Malicious) |
| `T2-Benign-Geometry` | Benign crop / resize | Center crop `90%, 75%`; resize `1024px, 512px` | Benign Edited (if authorized/unclaimed) |
| `T3-Benign-ISP` | Computational photo / screenshot | HDR/portrait blur, OS screenshot re-capture | Benign Authentic (False-Positive Control) |
| `T4-Strip-Metadata` | Provenance stripping | Strip APP11/JUMBF/XMP/EXIF | `ABSENT_PROVENANCE` (never auto-"tampered") |
| `T5-Manifest-Corrupt` | Malicious JUMBF/CBOR | Byte flip, invalid `c2pa.hash.data` exclusion, untrusted self-signed cert | `INTEGRITY_VIOLATION` / `UNTRUSTED_SIGNER` |
| `T6-Integrity-Clash` | Desynchronized cross-layer | Valid C2PA human-capture claim + embedded AI watermark / spliced patch | `CONFLICTING_EVIDENCE` |
| `T7-Spatial-Substitution` | Tile collage / permutation | Swap tile `(r1,c1) <-> (r2,c2)` or cross-image tile splice | `SPATIAL_INTEGRITY_FAIL` (where refs exist) |
| `T8-WM-Attack` | Watermark stress | WAVES-style crop/blur/JPEG + transplantation onto clean image | `WM_REMOVED` / `WM_TRANSPLANT_MISMATCH` |
| `T9-Passive-Manip` | Localized manipulation | Splicing, copy-move, diffusion inpainting (`1%`, `5%`, `20%` area) | `PASSIVE_ANOMALY` (with pixel mask) |
| `T10-Malformed` | Parser resilience | Truncated headers, `100000x100000` `IHDR`, 0-byte BMFF box | `BOUNDED_PARSE_REJECT` (no crash/OOM) |

---

## 3. Ablation Study Plan

1. **Ablation 1 — Provenance Only** (`C2PA + PKI` without passive forensics or watermarks)
2. **Ablation 2 — Passive Forensics Only** (Classical residuals + calibrated localizer without provenance)
3. **Ablation 3 — Watermark Only** (Proactive watermark detector where cohort `C2` applies)
4. **Ablation 4 — Spatial Integrity Only** (Where tile references exist in cohort `C1`)
5. **Ablation 5 — Naive Scalar Linear Average** (Banned baseline demonstrating Rule 16 failure modes)
6. **Ablation 6 — Full CRYPTOLENS Typed Policy** (All applicable modules + conflict rules + abstention)
7. **Leave-One-Module-Out Ablations** (Full framework minus PKI offline policy, minus calibration, minus abstention)

---

## 4. Split Hygiene & Statistical Protocol

- **Splitting**: Deterministic SHA-256 hash-based grouping by `source_asset_id` / `camera_id` (`70%` dev/calibration, `30%` locked held-out test; zero cross-split source reuse or near-duplicates via exact + dHash clustering).
- **Pre-registered Thresholds**: Calibration parameters (temperature scaling, abstention thresholds targeting `FPR <= 0.05` on benign controls) are locked on calibration splits **before** touching the held-out test set.
- **Statistical Inference**: Paired McNemar test for verdict error proportions (`alpha = 0.01`, Holm-Bonferroni multiplicity correction), `10,000`-resample cluster bootstrap confidence intervals (`95% CI`) over `source_asset_id`, and `a priori` power calculation (`statistical-power`) targeting `>= 80%` power for a `>= 5%` absolute MVR difference.
