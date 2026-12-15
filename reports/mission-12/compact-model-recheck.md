# CRYPTOLENS — Compact Permissive Neural Localizer Re-Verification (`M12-T18`)

- **Skills Applied:** `cryptolens-model-governance`, `supply-chain-risk-auditor`, `cryptolens-research-integrity`
- **Mission 09/11 Question (`HORIZON` / `M09-T15`):** Does any off-the-shelf permissive (`MIT`/`Apache-2.0`/`CC-BY-4.0`) pixel manipulation localization model ship with `< 50 MB` (`~52.4 MB` browser/CLI cap) serialized weights ready for OSS distribution without research-only (`TruFor`) or heavyweight (`SAFIRE`) burdens?

## 1. Authoritative Upstream Model Weight Audit (Verified Live `2026-12-15`)

| Model | Code License | Weight License | Format | Measured Size (Bytes / MiB) | `< 50 MB` Budget Check | OSS Core Disposition |
|---|---|---|---|---:|---|---|
| **`TruFor`** (`grip-unina/TruFor`, `trufor_research_v1.onnx`) | Nonprofit Research (+ MIT CMX) | **Research-Only / Non-Commercial** | ONNX (`275.7 MB`) / INT8 (`119.3 MB`) | `275,707,211 B` (`262.9 MiB`) FP32; `~119.3 MB` INT8 | **FAIL** (both size & license) | **Excluded from OSS distribution** (`RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE`) |
| **`SAFIRE`** (`mjkwon2021/SAFIRE`, `safire_encoder_v1` + `decoder_v1`) | `Apache-2.0` | `CC-BY-4.0` (Permissive) | ONNX (`opset 17`) | `372,244,497 + 16,483,491 = 388,727,988 B` (**`370.7 MiB`**) | **FAIL** (`7.4x` over cap; `3.70 GB` transient OS WS peak) | **Optional Plugin (`DEEP_RESEARCH` only)**; too large to bundle in CLI/MV3 |
| **`RelayFormer`** (`Wenn11/RelayFormer`, `arXiv:2508.09459`) | `MIT` | `Apache-2.0` (HF metadata) | Raw PyTorch `.pth` (`CWE-502` until exported) | `image-only.pth`: **`1,102,625,388 B`** (`1,051.5 MiB`); `video.pth`: **`1,102,605,543 B`** (`1,051.5 MiB`) | **FAIL** (`> 21x` over `< 50 MB` cap) | **Rejected for compact bundle** |
| **`Mesorch`** (`scu-zjz/Mesorch`, `arXiv:2412.13753`) | `MIT` | SegFormer `mit-b3` backbone + ConvNeXt/hybrid | PyTorch `.pth` (`mesorch-98.pth` / `mesorch_p-118.pth`) | `> 100 MB` (`mit-b3` + dual-branch hybrid) | **FAIL** (unexported `.pth` & `> 50 MB` parameter footprint) | **Deferred** (needs pruning/distillation + ONNX export) |
| **`SparseViT`** (`scu-zjz/SparseViT`, `arXiv:2412.14598`) | `CC-BY-4.0` | Transformer checkpoint | PyTorch `.pth` | `> 50 MB` ViT backbone | **FAIL** (no sub-50 MB ONNX release) | **Deferred** |
| **`TrustMark Q`** *(Proactive Watermark, Not Passive Localizer)* | `MIT` | `MIT` | ONNX (`encoder_Q` + `decoder_Q`) | `17,312,208 + 47,401,222 = 64,713,430 B` (`encoder 16.5 MiB`, **`decoder 45.2 MiB`**) | **PASS for Watermarking** (`decoder_Q < 50 MB`) | **Supported** (but proactive embedding only; not passive localization) |
| **`classical_ela_noise_v1`** *(CRYPTOLENS Built-in)* | `Apache-2.0 / MIT` | **No external weights** | Deterministic Rust/Python math | `0 B` weights | **PASS** | **Default localizer** (statistical advisory only) |

## 2. Empirical Conclusion (`Rule 13` Negative Result Preserved)
As of Mission 12 (`2026-12-15`), **no verified off-the-shelf permissive (`MIT`/`Apache-2.0`/`CC-BY-4.0`) passive pixel tamper localization ONNX model fits within `< 50 MB`** while maintaining generalization. CRYPTOLENS retains `classical_ela_noise_v1` as its bundled default, supports `SAFIRE` (`CC-BY-4.0`, `370.7 MiB`) as an optional local plugin in `DEEP_RESEARCH`, isolates `TruFor` as `[RESEARCH-ONLY]`, and designates knowledge-distilled `< 50 MB` passive localization as explicit post-publication future work.
