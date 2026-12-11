# CRYPTOLENS Redistribution & License Compliance Review (`M06-P02`)

**Review Date:** `2026-12-11`  
**Primary Skills Applied:** `cryptolens-model-governance`, `cryptolens-dataset-governance`, `supply-chain-risk-auditor`

---

## 1. Authored Code & Documentation

- **Root License ([LICENSE](file:///d:/Project/CRYPTOLENS/LICENSE)):** `Apache License, Version 2.0` (preserved cleanly from repository root commit `47538f7`).
- **Rust Workspace Crates (`crates/*`):** Declared `MIT OR Apache-2.0` in [Cargo.toml](file:///d:/Project/CRYPTOLENS/Cargo.toml), compatible with Apache-2.0 distribution and verified via [deny.toml](file:///d:/Project/CRYPTOLENS/deny.toml).
- **Python Reference Engine (`src/cryptolens_ref/`):** Declared `MIT` in [pyproject.toml](file:///d:/Project/CRYPTOLENS/pyproject.toml), compatible with Apache-2.0 distribution.

## 2. Third-Party Agent Skills (`.agents/skills/` & `skills.lock.json`)

| Source Family | Count | Upstream License | Redistribution Status | Required Notice Action |
|---|---:|---|---|---|
| Custom CRYPTOLENS Skills (`cryptolens-*`) | 20 | `MIT` | Included | Attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |
| Trail of Bits Skills | 24 | `CC-BY-SA-4.0` | Included under `CC-BY-SA-4.0` share-alike with exact commit pin `149d7b21f406` | Explicitly separated & attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |
| K-Dense-AI Scientific Skills | 13 | `MIT` | Included (`06ce43d05936`) | Attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |
| Obra Superpowers Skills | 10 | `MIT` | Included (`22f0b463e7a5`) | Attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |
| Udaysharmadev Gravitas | 2 | `MIT` | Included (`91300d175fcd`) | Attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |
| Apollo GraphQL (`rust-best-practices`) | 1 | `MIT` | Included (`de86cd9041c2`) | Attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |
| Anthropic (`skill-creator`) | 1 | `Apache-2.0` (`LICENSE.txt` preserved) | Included (`c82f95bc9d46`) | Attributed in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE) |

## 3. Model Weights & Code Separation (`Rule 14`)

| Model | Code License | Weight License | Included in Git? | Acquisition Path |
|---|---|---|---|---|
| **TrustMark Variant Q** (`adobe/trustmark`) | `MIT` | Adobe MIT/research distribution (`encoder_Q.onnx`, `decoder_Q.onnx`) | **NO** (`.gitignore`) | User runs `scripts/acquire_watermark_models.py` |
| **SAFIRE** (`mjkwon2021/SAFIRE` / `SAFIRE-Swift-MLX`) | `Apache-2.0` | `CC-BY-4.0` (attributed to Kwon et al., opened `2026-08-05`) | **NO** (`.gitignore`) | Optional external user run via `scripts/acquire_forensic_models.py` |
| **TruFor** (`grip-unina/TruFor` / `TruFor-Swift-MLX`) | **GRIP-UNINA Nonprofit Only** | **GRIP-UNINA Nonprofit Only** | **NO** (`.gitignore`, excluded from core OSS) | Optional separate nonprofit research verification only; never bundled into permissive releases |

## 4. Tracked Dataset & Fixture Assets

- **`datasets/pilot/` (`48` assets, `18` masks):** Procedurally generated deterministic fixtures (`CC0-1.0` / original research artifacts).
- **`datasets/forensics/` (`100` assets, `60` masks):**
  - Procedural ISP & procedural whole-synthetic sources (`CC0-1.0`).
  - `scikit-image` (`BSD-3-Clause`) standard sample images originating from: `astronaut` & `hubble_deep_field` (`PublicDomain-NASA`), `chelsea` & `coffee` (`CC0`), `retina` (`CC0-1.0`, Häggström 2014), `rocket` (`PublicDomain-SpaceX`), `immunohistochemistry` (`PublicDomain-Research` / CMMI no known restrictions), and `stereo_motorcycle` (`Middlebury 2014`, Scharstein et al. 2014, academic/CC-BY-4.0 attribution documented in [NOTICE](file:///d:/Project/CRYPTOLENS/NOTICE)).
- **`experiments/*/fixtures/`:** Synthetically generated C2PA, spatial, and watermark test fixtures (`CC0-1.0` / `*.test` non-production keys only). Zero personal media or private EULA datasets (`FaceForensics++`, `DFDC`, etc.) are committed.
