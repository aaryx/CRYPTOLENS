# CRYPTOLENS Mission 05 — Passive Image Forensics Literature & Protocol Review (`M05-T02`)

**Primary Skills Applied:** `literature-review`, `research-lookup`, `citation-management`, `cryptolens-image-forensics`  
**Supporting Skills Applied:** `scientific-critical-thinking`, `cryptolens-research-integrity`

---

## 1. Scope & Foundational Distinctions

Mission 05 evaluates **passive** (reference-free, zero-watermark, zero-C2PA) pixel manipulation detection and localization methods. In accordance with CRYPTOLENS Rules 8, 13, 14, and 15:

1. **Manipulated-Region Localization vs. Whole-Image Synthetic Classification:** Pixel-level Image Manipulation Detection & Localization (`IMDL`) models contrast *locally forged patches* against surrounding *unmanipulated camera statistics* (noise residuals, CFA patterns, JPEG quantization boundaries). When evaluated on **100% fully AI-generated images**, contrast-based IMDL models lack an authentic background reference and frequently emit near-zero or erratic localization masks (`[VERIFIED literature risk: Guillaro2023TruFor, Ma2024IMDLBenCo]`). Whole-image synthetic detection (e.g., `Ojha2023UnivFD`) must never be mislabeled as spatial tamper localization.
2. **Permissive Code vs. Restricted Weights (`Rule 14`):** Auditing upstream repositories revealed sharp divergence between permissive research wrappers (`CC-BY-4.0`, `MIT`, `Apache-2.0`) and checkpoint licensing (`TruFor` strictly informational/nonprofit vs. `SAFIRE`/`CAT-Net` explicitly opened to `CC-BY-4.0` weights in 2026 vs. `RelayFormer` `MIT`/`Apache-2.0`).

---

## 2. Primary Families Audited

### 2.1 Learned Multi-Modal & Transformer IMDL Frameworks

- **TruFor (`Guillaro2023TruFor`, CVPR 2023, `grip-unina/TruFor` @ `ae54475df6f4`):** Combines RGB (`SegFormer MiT-B2`) with a learned camera-model noise residual backbone (**`Noiseprint++`**, extending `Cozzolino2019Noiseprint`) via Cross-Modal Calibration (`CMX`).Crucially, TruFor outputs **three distinct quantities**: (a) pixel anomaly logits (`localization`), (b) a learned **reliability / confidence map** (`confidence`, trained to predict per-pixel localization reliability to suppress flat/uninformative false alarms), and (c) an `8-128-1` MLP image-level detection score computed from confidence-weighted summary statistics. **License Constraint:** GRIP-UNINA strictly restricts both code and weights to *informational and nonprofit research purposes* (`EXCLUDED` from any commercial OSS core).
- **SAFIRE (`Kwon2025SAFIRE`, AAAI 2025, `mjkwon2021/SAFIRE` @ `ec2af6af8c78`):** Adapts `SAM ViT-B` (`1024x1024`) with forensic adapters for automatic grid-prompt binary forgery segmentation and multi-source provenance partitioning. **License Advantage:** Author Myung-Joon Kwon relaxed code to **`Apache-2.0`** and weights to **`CC-BY-4.0`** (`2026-08-05`), enabling commercial-compatible research integration when accompanied by attribution notices.
- **CAT-Net (`Kwon2021CATNet`, WACV 2021 / IJCV 2022, `mjkwon2021/CAT-Net` @ `5eb85900b0e7`):** Dual-stream `HRNet-W48` RGB + DCT quantization/histogram trace stream targeting JPEG compression inconsistencies. Relaxed to **`Apache-2.0` code / `CC-BY-4.0` weights**; sensitive to complete PNG conversion or heavy social re-encoding that overwrites original DCT headers.
- **IMDL-BenCo & SparseViT (`Ma2024IMDLBenCo`, NeurIPS 2024; `Su2025SparseViT`, AAAI 2025, `scu-zjz/IMDLBenCo` @ `d9f35b368297`):** Exposed systematic protocol defects in prior IMDL papers—notably mixing **oracle per-image thresholding** (`fixed-vs-best-F1` inflation), failing to evaluate on empty authentic masks, and omitting source-split checks across CASIA/Columbia/IMD2020. `SparseViT` replaces handcrafted SRM filters with non-semantic sparse self-attention (`CC-BY-4.0` codebase).
- **Mesorch (`Zhu2025Mesorch`, AAAI 2025, `scu-zjz/Mesorch`):** Multi-scale high/low-frequency DCT ConvNeXt + transformer hybrid (`MIT` license repository).
- **RelayFormer (`Huang2025RelayFormer`, ICLR 2026, `WenOOI/RelayFormer` @ `23c973fc9561` & HF `Wenn11/RelayFormer`):** Uses Global-Local Relay Attention (`GLoRA`) across unified image and video sequences to process native-scale patches without destructive global resizing (`MIT` code + `Apache-2.0` HuggingFace checkpoints; `1.10 GB` `image-only.pth`).
- **MVSS-Net / MVSS-Net++ (`Chen2021MVSSNet`, ICCV 2021 / TPAMI 2022, `dong03/MVSS-Net` @ `cc2aed77a823`):** Multi-view edge-supervised Bayar + Sobel convolutions; legacy codebase targets Python 3.6 + `nvidia-apex` CUDA 10.1 (`License` unspecified).
- **DG-Force (`Yao2026DGForce`, ECCV 2026, `PKU-OV3-LAB/ECCV2026-DG-Force` @ `8ad23d930352`) & F2Mamba (`Zhao2025F2Mamba`, `ii-zy/F2Mamba` @ `07e11c29d284`):** Recent edge/cue-disentanglement and Vision Mamba models; `F2Mamba` depends on Linux CUDA kernels (`causal_conv1d==1.0.0`, `mamba_ssm==1.0.1`, local `selective_scan`), precluding portable Windows CPU/ONNX/WASM execution without custom kernel porting.

### 2.2 Classical Statistical & Physical Forensics (`cryptolens-image-forensics`)

- **Error Level Analysis (ELA):** Computes residual magnitude between an image and a controlled JPEG re-save (`Q=90..95`). Frequently misapplied in amateur tools: edges, text, saturated highlights, and synthetic textures exhibit high residuals even on authentic captures.
- **Local Noise Variance & High-Pass Residuals (Wavelet MAD / SRM-style):** Estimates spatially varying sensor noise standard deviation (`sigma` via Haar/Daubechies HH1 median absolute deviation or local high-pass variance); compromised by smooth sky/wall regions (`flat texture failure`) and global denoising.
- **JPEG 8x8 Block Artifact & Grid Alignment (BAG):** Measures interior vs. 8x8 block-boundary gradients and second-difference discontinuities (`Verma2020DoubleJPEG`, `Tondi2020PrimaryQuant`); vanishes after PNG export, non-mod-8 cropping, or heavy single-pass quantization.
- **Copy-Move Keypoint Matching (ORB / Block Cosine):** Detects duplicated textured regions within the same image; fails on homogeneous solid-color patches, mirrored symmetry, or heavy geometric warping.

### 2.3 Calibration, Reliability Mapping, OOD & Selective Prediction

- **Reliability & Selective Classification (`Geifman2017Selective`, `Guo2017Calibration`, `Angelopoulos2021Conformal`):** Raw spatial logits are frequently overconfident under JPEG recompression, small tamper masks (`<2%` image area), or smooth regions. Temperature/Platt scaling fitted strictly on held-out calibration folds (never test folds), paired with pixel-correlation awareness (`Rule`: image-level cluster bootstrap rather than treating correlated pixels as $N=HW$ i.i.d. points) and abstention via risk-coverage curves, aligns passive localization with CRYPTOLENS's selective-evidence policy.

---

## 3. Gaps Identified for Mission 05 Execution

1. **Zero-Pickle SafeTensors / ONNX Gap:** Official academic releases distribute `.pth`/`.pth.tar` Python pickle archives (`CWE-502`). Safe deployment requires sourcing verified `.safetensors` or performing isolated conversion to SHA-256-locked `.onnx`.
2. **Benign Confounders & Watermark Cross-Signal Interference:** Little prior work tests whether **robust invisible watermarks (`TrustMark Q`) trigger false-positive anomaly spikes** in passive frequency/noise detectors (`M05-T12`).
3. **Sub-Signal vs. Cryptographic Ontology Gap:** Existing tools blur red pixel masks with cryptographic proof. CRYPTOLENS separates passive pixel masks (`PASSIVE_FORENSIC_ANOMALY`, `LOW_RELIABILITY_REGION`, `UNKNOWN_REGION`) from exact `CRYPTOGRAPHIC_REFERENCE_MISMATCH`.
