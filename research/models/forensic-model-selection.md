# CRYPTOLENS Mission 05 — Passive Forensic Model Selection Rationale (`M05-T03`)

**Primary Skills Applied:** `cryptolens-model-governance`, `cryptolens-onnx-inference`, `supply-chain-risk-auditor`

## 1. Selection Criteria Under Hardware & Security Constraints

Target host constraints:
- **Compute:** AMD Ryzen 5 5600H (`~7.34 GiB` usable RAM), NVIDIA RTX 3050 Laptop (`4 GB VRAM`), `~16.5 GB` free `C:` system drive / `164.3 GB` free `D:` workspace drive.
- **Security:** Strictly zero pickle (`torch.load`) runtime deserialization; deterministic SHA-256 lockfile verification (`models/model-lock.json`); offline runtime (`network_egress_allowed: false`); clear license isolation.

## 2. Candidate Evaluation Summary

1. **Selected Permissive Core Candidate — `SAFIRE` (`Apache-2.0` code / `CC-BY-4.0` weights):**
   - Verified pure `.safetensors` origin (`alastorid/SAFIRE-Swift-MLX`, `370.14 MiB`, 348 tensors, SHA-256 `88477a26...`, upstream `mjkwon2021/SAFIRE @ ec2af6af`).
   - Provides a commercial-compatible learned baseline (`encoder` + automatic grid `mask_decoder`), albeit constrained to fixed `1024x1024` input resizing (`ViT-B` CPU cost is heavier than MiT-B2) and without a dedicated learned pixel reliability head.
2. **Selected Research-Only Comparison Backend — `TruFor` (`GRIP-UNINA Informational / Nonprofit License`):**
   - Verified pure `.safetensors` origin (`alastorid/TruFor-Swift-MLX`, `262.18 MiB`, 927 tensors, SHA-256 `3b2c7146...`, upstream `grip-unina/TruFor @ ae54475d`).
   - Essential scientific comparison target because it natively outputs **four calibrated architectural heads**: `localization` (`[1,2,H,W]`), authentic learned **confidence/reliability map** (`[1,1,H,W]`), **8-128-1 MLP detection logit** (`[1,1]`), and **Noiseprint++ residual** (`[1,1,H,W]`) at dynamic native resolutions (`256x256..1024x1024`).
   - Strictly flagged `research_only_noncommercial: true` and `excluded_from_oss_core: true`.
3. **Selected Core FOSS Default Baselines — `Classical Forensic Suite` (`MIT / Apache-2.0`, zero weights):**
   - Deterministic `ELA`, `LocalNoiseResidual`, `JpegBlockGrid`, `LocalFrequencyAnomaly`, and `CopyMoveOrb` running purely on `numpy` / `scipy` / `opencv-python-headless` / `pillow` (`< 60 MiB` RAM).
4. **Rejected / Deferred Candidates:**
   - `RelayFormer` (`1.10 GB` `.pth` pickle checkpoint, heavy on `8 GB` RAM); `F2Mamba` (`mamba_ssm`/`causal_conv1d` Linux CUDA kernels); `MVSS-Net` (`Python 3.6` + `nvidia-apex` + unspecified license); `CAT-Net v2` / `DG-Force` (external Google/Baidu Drive download links).

## 3. Isolated `.safetensors -> Opset 17 ONNX` Conversion Architecture

Both `TruFor` (`trufor_research_v1.onnx`) and `SAFIRE` (`safire_enc_v1.onnx` / `safire_dec_v1.onnx`) are verified from pure `.safetensors` files inside `D:\Project\CRYPTOLENS\.conv_venv` (isolated CPU-only conversion tooling on `D:\`, `0` bytes `.pth` pickle loaded), parity-tested against PyTorch CPU, and locked by SHA-256 in `models/model-lock.json` so core `.venv` runtime runs strictly in offline `onnxruntime` (`1.32.0`) with zero `torch` dependency.
