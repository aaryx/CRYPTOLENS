# Compact Pre-Trained `<50 MB` Permissive Forensic Model Investigation (`M09-T15`)

**Date:** 2026-12-13  
**Mission Gate:** `M09-T15` (Check whether a genuine, compact `<50 MB`, permissive-licensed `MIT` / `Apache-2.0` pre-trained manipulation localization ONNX checkpoint exists without training new models or silently re-using heavyweight/restricted checkpoints.)

## 1. Investigation Summary & Negative Result
After auditing primary upstream repositories, license manifests (`research/datasets/model-licensing-register.md`), and external literature searches conducted during Mission 09 (`M09-T15`):

- **Result:** **NO suitable pre-trained `<50 MB` permissive (`MIT`/`Apache-2.0` code + weights) pixel-level manipulation localization ONNX checkpoint was found off-the-shelf.**
- **Zero-Fabrication & Zero-Training Compliance:** Per Mission 00/09 constraints (no large custom neural training, no silent redistribution of restricted research weights), CRYPTOLENS documents this negative gap transparently rather than relabeling semantic segmentation backbones (`e.g., agricultural TinySegFormer`) or smuggling heavyweight/NC weights under permissive claims.

## 2. Audited Candidates & Rejection Reasons
| Candidate | Code License | Weight / Model Constraint | Approximate Footprint | Disposition (`M09-T15`) |
|---|---|---|---|---|
| **TruFor** (`grip-unina/TruFor`) | Custom / Research (`GRIP-UNINA`) | **`[RESEARCH-ONLY]` Nonprofit License** (`RESEARCH_ONLY_LICENSE_BLOCKED`) | `~260 MB` FP32 (`~119 MB` M08 INT8) | Retained strictly opt-in (`DEEP_RESEARCH` research mode only); **REJECTED** as default redistributable model |
| **SAFIRE** (`kailingchen`/M05 profile) | `Apache-2.0` / Research | `CC-BY-4.0` weights (`~370.7 MB`) + `3.70 GB` transient OS Working Set peak | `370.7 MB` ONNX (`>> 50 MB`) | Excluded from `<50 MB` default profile (`DEEP_RESEARCH` explicit opt-in only) |
| **IMDL-BenCo** (`scu-zjz/IMDLBenCo`) | `CC-BY-4.0` framework | Framework code (`MVSS-Net`, `PSCC-Net`, `ManTra-Net`, etc.) inherits individual upstream academic/NC weights; no universal `<50 MB` permissive ONNX suite | Various (>50 MB / multi-checkpoint) | **REJECTED** for default distribution; license & weight heterogeneity conflicts with `Rule 14` |
| **ManTra-Net** | Academic/Research | Legacy TensorFlow `.h5` research weights without commercial permissive weight declaration | Lightweight CNN, legacy TF graph | **REJECTED** (legacy `.h5`, unclear commercial weight license, lacks native ONNX release) |
| **Classical ELA + Haar Noise Residual** (Existing CRYPTOLENS) | `MIT` (In-repo `cryptolens_ref`) | Pure NumPy / Pillow / OpenCV (`0` external weight downloads, `<5 MB` runtime footprint) | `~0 MB` weights | **SELECTED DEFAULT** for per-frame video localization (`classical_ela_noise_v1`) |

## 3. Architectural Impact
- Default video verification profiles (`FAST`, `BALANCED`) use deterministic `classical_ela_noise_v1` spatial maps plus temporal forensics (`JSD`, optical flow MAD, block/Laplacian residuals, perceptual `dHash64`).
- `TruFor` remains strictly guarded behind `allow_research_models=True` (`use_opt_in_trufor=True`) and `TrustMark Variant Q` (`decoder_Q.onnx`, `MIT`, `~45 MB`) serves strictly as the **proactive** per-frame watermark probe (`M09-T17`), not passive localization.
