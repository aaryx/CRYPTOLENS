# CRYPTOLENS Mission 04 — Watermarking Literature & Technical Review (`M04-T02`)

**Primary Skills:** `literature-review`, `research-lookup`, `citation-management`, `cryptolens-watermarking`  
**Supporting Skills:** `scientific-critical-thinking`, `cryptolens-research-integrity`

> **Evidence Classification Tagging:** Verified source facts observed directly from upstream repositories (`README.md`, `LICENSE`, source implementations) and verified bibliographic records are marked `[VERIFIED]`; empirical expectations not yet measured locally are marked `[HYPOTHESIS]`.

---

## 1. Architectural Taxonomy: Post-Processing vs. Generation-Specific Watermarking

1. **Post-Processing arbitrary-image watermarks (`TrustMark`, `Watermark Anything`, `StegaStamp`, `VideoSeal` image mode, Classical DCT/DWT):**
   - Accept arbitrary decoded RGB images (real camera captures, CGI, or edited composites) `[VERIFIED]`.
   - Embed a residual perturbation scaled inversely or adaptively to local content before asset encoding and C2PA signing `[VERIFIED]`.
   - **Transferability limitation:** Because both embedder and open-source detector/decoder weights operate independently of the scene semantics, residual transplantation or white-box optimization (`An2024WAVES`) remains a live threat (`TH-09`, `TH-10`).
2. **Generation-Specific watermarks (`Stable Signature` [Fernandez2023StableSignature], `Tree-Ring` [Wen2023TreeRing]):**
   - Rooting binary weights inside a VAE decoder (`Stable Signature`) or structured Fourier keys into initial diffusion noise (`Tree-Ring`) restricts operation strictly to images synthesized by that instrumented diffusion pipeline `[VERIFIED]`.
   - **Disqualification as general creator encoders:** Generation-specific systems **cannot** watermark real camera photographs or edited third-party assets `[VERIFIED]`. Furthermore, Tree-Ring (`Lin2025CrackInBark`) and neural detectors remain vulnerable to public-knowledge / regeneration laundering attacks (`An2024WAVES`).
3. **Domain-Specialized / Facial Landmark Watermarks (`LIDMark` [Wu2026LIDMark]):**
   - Interleaves 136-D facial landmark geometry with a 16-D source identifier (`152-D` packet) trained and benchmarked strictly on face portraits (`CelebA-HQ`, `LFW`) `[VERIFIED]`.
   - **Prohibition on generalization:** Facial-landmark coupling fails or becomes semantically undefined on general non-face scenes (landscapes, screenshots, synthetic documents) `[VERIFIED]`.

---

## 2. Detailed Methodological Evaluation of Candidate Systems

### 2.1 TrustMark (`adobe/trustmark`, commit `4c60b9fdb412`) `[VERIFIED]`
- **Mechanism:** Resolution-agnostic neural residual watermark (`encoder_{Q,P,B,C}.onnx` operating on `256x256` normalized `[-1,1]` RGB input and bilinear residual re-injection onto arbitrary cover resolutions; `decoder_{Q,P,B,C}.onnx` at `256x256` or `224x224` for `P`).
- **Payload & ECC:** Total raw latent payload = `100 bits` protected by Bose–Chaudhuri–Hocquenghem (BCH) codes across 4 schema profiles:
  - `Schema 0 (BCH_SUPER)`: `40` payload bits, `56` ECC bits, up to `8` bit errors corrected.
  - `Schema 1 (BCH_5)`: `61` payload bits, `35` ECC bits, up to `5` bit errors corrected.
  - `Schema 2 (BCH_4)`: `68` payload bits, `28` ECC bits, up to `4` bit errors corrected.
  - `Schema 3 (BCH_3)`: `75` payload bits, `21` ECC bits, up to `3` bit errors corrected.
- **C2PA Soft-Binding Alignment:** Directly integrates with `c2pa.soft-binding` (`alg: "com.adobe.trustmark.Q"`), carrying random identifier lookup keys paired with `c2pa.watermarked` actions.
- **License & Runtime Fit:** Explicitly `MIT License` across code **and** official ONNX artifacts (`encoder_Q.onnx` `17.31 MB`, `decoder_Q.onnx` `47.40 MB`) published on Adobe's CAI CDN (`rust/crates/xtask/src/main.rs`). Zero PyTorch runtime dependency needed via `onnxruntime`.

### 2.2 Watermark Anything (`facebookresearch/watermark-anything`, commit `2c08af04d037`) `[VERIFIED]`
- **Mechanism:** Localized multi-bit extractor + pixel tamper/region localization mask predictor (`32-bit` payload per detected region).
- **Licensing Constraint:** Code is `MIT`, while checkpoints split between **`wam_mit.pth` (`MIT License`, SA-1B subset)** and `wam_coco.pth` (`CC-BY-NC`, non-commercial).
- **Operational Fit:** Valuable future M04/M05 research candidate for multi-region/localized splice scenarios, **but** distributes only PyTorch `.pth` checkpoints natively (requiring isolated PyTorch conversion + smaller `32-bit` capacity without built-in BCH schema).

### 2.3 VideoSeal (`facebookresearch/videoseal`, commit `f12875a9b5e7`) `[VERIFIED]`
- Temporal propagation for video plus image mode (`arXiv:2412.09492`), MIT code, PyTorch `.pth`/TorchScript packaging and heavier VRAM/memory footprint (`8 GB` host RAM constraint favors ONNX TrustMark first).

### 2.4 Classical Frequency-Domain Baselines (`Preda2013SemiFragile`, `Qi2015SVDSemiFragile`, QIM/Spread-Spectrum 8x8 DCT)
- No neural model weights (`0 bytes` weights, pure NumPy/SciPy math), deterministic under fixed parameters, useful solely as transparent controlled baselines — fragile to geometric crop/rotate and lower visual quality at comparable noise margins.

### 2.5 WAVES Robustness Framework (`An2024WAVES`, ICML 2024) & C2PA Soft Bindings
- Establishes multi-family stress methodology (compression, geometric crops/scaling, photometric jitter, blur/noise, combined multi-step chains) and demonstrates that regeneration/diffusion laundering removes post-hoc watermarks while preserving visual content, mandating conservative **absent-watermark semantics** (`NO_WATERMARK_DETECTED` != manipulated).
- C2PA `c2pa.soft-binding` explicitly mandates that soft-binding lookups recover **candidate provenance history** for independent validation and **never replace cryptographic hard bindings**.

---

## 3. Research Gaps Motivating CRYPTOLENS Mission 04

1. **Unauthenticated Error Correction Risk:** Existing watermarking libraries treat successful BCH decoding (`bitflips != -1`) cleanly as `detected=True` without binding recovered payloads against signed local registry proofs or verifying candidate byte integrity.
2. **Desynchronized Evidence (`Nemecek2026AuthenticatedContradictions`):** Real-world stripping destroys `c2pa.hash.data` while leaving TrustMark soft bindings intact — existing stacks either ignore stripped assets or treat soft-binding lookups as unconditional authenticity. CRYPTOLENS separates **detector bit recovery**, **signed local registry record verification**, **historical manifest signature validation**, and **current candidate hard/spatial integrity**.
