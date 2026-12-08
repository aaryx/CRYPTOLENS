---
name: cryptolens-model-governance
description: Use when verifying third-party neural model origins, code vs. weight licenses, SHA-256 weight digests, safe deserialization formats, model cards, or drift/replacement procedures in CRYPTOLENS.
license: MIT
compatibility: Offline governance & hash verification; prohibits loading untrusted pickle/PyTorch checkpoints in production.
metadata:
  author: CRYPTOLENS
  version: "1.0.0"
  domain: model-governance
---

# CRYPTOLENS Model Governance

Enforces strict provenance, license separation, cryptographic hash pinning, safe serialization, and lifecycle governance for all ML models in CRYPTOLENS.

## Scope Boundaries
- **In scope**: Upstream model origin verification, separate auditing of **code license** vs. **model-weight license** vs. **training-dataset license**, SHA-256 weight pinning, safe formats (`onnx`, `safetensors`) vs. unsafe pickle (`pt`/`pth`/`ckpt`), model card documentation, known failure modes, calibration drift checks, and replacement/deprecation procedures.
- **Out of scope**: Training new models, ONNX execution profiling (`cryptolens-onnx-inference`), and dataset split governance (`cryptolens-dataset-governance`).

## Required Prerequisites
- Official repository URL, commit SHA or release tag, and explicit weight download source + license file.
- Policy understanding that an MIT/Apache-2.0 repository often ships weights under a **more restrictive** license (e.g., CC BY-NC-SA 4.0, CC BY-NC 4.0, or research-only EULA).

## Step-by-Step Workflow
1. **Verify origin & separate three licenses**: Record (a) source-code license, (b) pretrained weight-file license, and (c) underlying training-dataset restrictions. Never inherit the code repo's MIT/Apache badge onto weights without checking the weight license!
2. **Pin exact artifact digests**: Record model version, source URL, file size, and SHA-256 hash in `research/datasets/model-licensing-register.md` (and runtime manifest). Refuse unverified downloads.
3. **Reject unsafe deserialization formats**: Ban `torch.load` / `pickle` / arbitrary `.pt` loading in any production or browser-facing pipeline; require conversion and verification into `.onnx` or `.safetensors` inside an isolated inspection sandbox.
4. **Document a CRYPTOLENS Model Card**: Record architecture, input/output contracts, training domain, known blind spots (e.g., OOD synthetic images, heavy compression, resolution bounds), and calibration metrics.
5. **Monitor drift & govern replacement**: Define quantitative regression gates (AUROC, Pixel-F1, ECE, FPR on negative controls, native/browser parity) required before promoting or replacing any model version.

## Security Considerations
- **Arbitrary code execution via pickle (`CWE-502`)**: Standard `.pt`/`.pth` checkpoints execute embedded Python opcodes (`__reduce__`) on load. Never load unverified `.pth` files outside an isolated disposable environment.
- **License contamination**: Bundling a `CC BY-NC` weight file (e.g., TruFor) directly inside an Apache-2.0/MIT commercial-compatible package creates licensing conflict; keep non-commercial research weights excluded from core OSS distributions or strictly optional/research-only with explicit user download & acceptance.

## Common Failure Cases
- **Code-vs-weight license conflation**: Assuming TruFor weights are MIT/Apache simply because another wrapper repo is MIT.
- **Unpinned HuggingFace `main` fetches**: Downloading `latest` weights dynamically without SHA-256 verification.
- **Missing OOD disclosures**: Shipping a detector without documenting known collapse on modern diffusion generators or social-media compression.

## Expected Output Format
- **Model Governance Record**: `model_id | upstream_repo | weight_source | code_license | weight_license | oss_bundling_allowed | format (ONNX/SAFETENSORS/PT_RESTRICTED) | sha256 | known_limitations | replacement_criteria`

## Validation Requirements
- Verified hash match before any model inference; zero `pickle`/`torch.load` usage in any runtime inference code; explicit license classification (`PERMISSIVE_BUNDLABLE` vs `NON_COMMERCIAL_RESEARCH_ONLY` vs `EXCLUDED`).

## Authoritative Reference Index
- Mitchell et al. (2019), *Model Cards for Model Reporting*, FAT* 2019.
- Hugging Face Safetensors security model & CWE-502 (Deserialization of Untrusted Data).
- TruFor (`grip-unina/TruFor`), TrustMark (`adobe/trustmark`), WAM (`facebookresearch/watermark-anything`), VideoSeal (`facebookresearch/videoseal`) repositories.
- CRYPTOLENS Permanent Operating Rules 14, 18.

## Positive Activation Examples
- "Audit code vs. weight licenses for TruFor, TrustMark, Watermark Anything, and VideoSeal."
- "Check whether a checkpoint format poses CWE-502 deserialization risk before inspecting it."

## Negative Activation Examples
- "Profile ONNX Runtime WebGPU memory usage." -> Use `cryptolens-onnx-inference` / `cryptolens-wasm-webgpu`.
- "Check CASIA v2 near-duplicate images." -> Use `cryptolens-dataset-governance`.

## Cross-Skill Dependencies
- Pairs with: `supply-chain-risk-auditor`, `cryptolens-onnx-inference`, `cryptolens-tamper-localization`, `cryptolens-watermarking`, `cryptolens-reproducibility`.
