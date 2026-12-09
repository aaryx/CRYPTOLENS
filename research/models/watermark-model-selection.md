# CRYPTOLENS Mission 04 — Watermark Model Selection (`M04-T03`)

**Primary Skills:** `cryptolens-model-governance`, `supply-chain-risk-auditor`, `cryptolens-onnx-inference`  
**Supporting Skills:** `cryptolens-reproducibility`, `gravitas-highstakes`

## 1. Selection Criteria & Hardware Constraints

- **Hardware Target:** AMD Ryzen 5 5600H (~8 GB host RAM, `15.10 GB` free `C:` / `164.36 GB` free `D:`), CPU-first deterministic execution.
- **Security Constraints (`SECURITY.md`, Rule 14, Rule 18):**
  1. Runtime inference must use **`.onnx` or `.safetensors` ONLY** — zero PyTorch `.pt`/`.pth`/`.ckpt` `pickle` loading (`CWE-502`).
  2. Both source code AND pretrained weights must carry a **verified permissive license** compatible with CRYPTOLENS's Apache-2.0 / MIT codebase.
  3. Model acquisition MUST be decoupled into an explicit offline-cache script (`scripts/acquire_watermark_models.py`) pinning SHA-256 digests in `models/model-lock.json`; runtime code MUST disable automatic downloads.

## 2. Candidate Evaluation Summary

| Candidate | Decision | Rationale |
|---|---|---|
| **TrustMark Variant `Q`** (`adobe/trustmark` commit `4c60b9fdb4125fca3001f0803e6890a6b55371ac`) | **SELECTED (Primary Production-Candidate Model)** | Official **MIT License** across code and weights; official pre-exported ONNX files (`encoder_Q.onnx` ~16.5 MiB, `decoder_Q.onnx` ~45.2 MiB, ~61.7 MiB total) published directly on Adobe's CAI CDN; `100`-bit raw payload with built-in BCH ECC (`BCH_SUPER` 40-bit through `BCH_3` 75-bit); direct C2PA `com.adobe.trustmark.Q` soft-binding profile; zero PyTorch required. Variant `Q` preferred over `P` (`224x224`) / `C` (`256x256`) per Adobe's balanced quality-vs-robustness recommendation (`Q` default for C2PA `c2pa.soft-binding` JS/Rust). |
| **TrustMark Variant `P` / `B` / `C`** | Deferred optional variants | Available from the same CAI ONNX CDN; unnecessary disk duplication on 8 GB RAM host during Mission 04 pilot. |
| **Watermark Anything (WAM `wam_mit.pth`)** | **Secondary Future Research Comparison (Deferred)** | SA-1B checkpoint (`wam_mit.pth`) carries MIT license (`wam_coco.pth` is `CC-BY-NC`), offers `32`-bit localized multi-region extraction, **but** distributes only PyTorch `.pth` weights requiring isolated PyTorch export (`CWE-502` sandbox conversion) and lower `32`-bit capacity. |
| **LIDMark** (`vpsg-research/LIDMark`) | **Excluded from general encoder scope** | Apache-2.0 code, restricted strictly to human portraits (`136-D` facial landmarks + `16-D` ID trained on `CelebA-HQ`/`LFW`); cannot operate reliably on non-face imagery. |
| **Classical 8x8 Block-DCT QIM / Spread-Spectrum** | **SELECTED (Controlled Non-Neural Baseline)** | Pure NumPy/SciPy math (`0` neural weights, `0` CWE-502 exposure); provides controlled interpretability reference against learned ONNX models (`M04-T06`). |
