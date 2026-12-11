# CRYPTOLENS Mission 05 — Passive Forensic Model Licensing & Supply-Chain Register (`M05-T03`)

**Primary Skills Applied:** `cryptolens-model-governance`, `supply-chain-risk-auditor`, `cryptolens-onnx-inference`  
**Supporting Skills Applied:** `gravitas-highstakes`, `cryptolens-reproducibility`

---

## 1. Core Architectural Policy (`CWE-502` & Commercial/Research Separation)

1. **Zero Pickle Runtime Policy (`CWE-502`):** Runtime verification in CRYPTOLENS (`.venv`) uses **strictly** `onnxruntime` + SHA-256-locked `.onnx` models in `models/model-lock.json`. PyTorch `.pth`/`.pth.tar` pickle deserialization (`torch.load`) is forbidden in runtime verification paths and avoided even during conversion by acquiring `.safetensors` archives (`safetensors.torch.load_file`).
2. **Permissive Core vs. Nonprofit Research Separation (`Rule 14`):** No nonprofit/non-commercial weights (specifically `GRIP-UNINA` **TruFor**) may be bundled into any general-distribution open-source package or commercial build. Research-only comparison backends reside behind explicit isolation flags and mandatory license notices.

---

## 2. Independent 3-Layer License Audit

| Model / Artifact | Upstream Repo & Exact Commit | Safe Weight Source (No Pickle) | Code License | Weight License | Training Data Restrictions | OSS Core Status |
|---|---|---|---|---|---|---|
| **SAFIRE** (`safire-vit-b-adaptor`) | `mjkwon2021/SAFIRE` (`ec2af6af8c789fb6359493a3e352f89c6fd8107f`) | `alastorid/SAFIRE-Swift-MLX` `model.safetensors` (`388,124,136` B, `sha256:88477a26fe3f6c5e4569ecb4b7b73b6db6a92adac093dd66641ee2e464dde62f`) derived from upstream `65bdf6880380162d...` | **Apache-2.0** | **CC-BY-4.0** (explicitly opened `2026-08-05` with attribution) | Underlying tampCOCO/CASIA/IMD/SafireMS original terms apply; user attribution required | **PERMISSIVE_CORE_CANDIDATE** (commercial-compatible with CC-BY-4.0 attribution; models excluded from Git) |
| **TruFor** (`trufor-cmx-mit-b2`) | `grip-unina/TruFor` (`ae54475df6f41a491d7615100feb19263dec13f7`) | `alastorid/TruFor-Swift-MLX` `model.safetensors` (`274,919,068` B, `sha256:3b2c7146303e984c43b2ebba9a13e41bb029a98aa5b29783c`) derived from upstream `ac1d90e329a72e0d...` | **GRIP-UNINA Informational / Nonprofit Only** (`cmx` subcomponents **MIT**) | **GRIP-UNINA Informational / Nonprofit Only** | Academic/nonprofit datasets; commercial/profit use expressly prohibited | **RESEARCH_ONLY_NONCOMMERCIAL** (**EXCLUDED from core OSS bundle**; optional separate research comparison only) |
| **RelayFormer** (`image-only.pth`) | `WenOOI/RelayFormer` (`23c973fc956195537d85148d124d6a146243f6c9`) | HuggingFace `Wenn11/RelayFormer/image-only.pth` (`1,102,625,388` B, `sha256:00a0f145ae4a98e6...`) | **MIT License** | **Apache-2.0** | Research IMDL datasets (CASIA/IMDLBenCo) | **DEFERRED** (`1.10 GB` `.pth` pickle checkpoint tight on 8 GB RAM / 4 GB VRAM vs SAFIRE/TruFor) |
| **CAT-Net v2** (`CAT_full_v2.pth.tar`) | `mjkwon2021/CAT-Net` (`5eb85900b0e72423c95a8d41bc835b86c8671f8a`) | Google Drive / BaiduYun external links | **Apache-2.0** | **CC-BY-4.0** (`2026-08-05`) | tampCOCO / compRAISE (`CC-BY-4.0`) + legacy corpora | **UNSELECTED FOR AUTOMATED ACQUISITION** (GDrive manual anti-bot links + `.pth.tar` pickle) |
| **F2Mamba** / **MVSS-Net** | `ii-zy/F2Mamba` (`07e11c29...`) / `dong03/MVSS-Net` (`cc2aed77...`) | Google Drive / external links | **MIT** (`F2Mamba`) / Unspecified (`MVSS-Net`) | Academic / Unspecified | Academic benchmarks | **EXCLUDED** (`F2Mamba` CUDA `mamba_ssm`/`causal_conv1d`; `MVSS-Net` legacy CUDA 10.1 `apex` & unclear license) |
| **Classical Suite** (`ELA`, `Noise`, `BAG`, `Freq`, `CopyMove`) | Native CRYPTOLENS (`src/cryptolens_ref/forensics/classical/`) | None (math/signal-processing only) | **MIT / Apache-2.0** | **N/A (No weights)** | None | **CORE_FOSS_BUNDLABLE** |
