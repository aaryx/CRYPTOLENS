# CRYPTOLENS Skill Activation Tests

This document records static routing validation and observed runtime agent activation checks across the 12 core scenarios defined in Mission 00 Section 20.

## 1. Automated Routing & Negative-Exclusion Matrix (`scripts/test_skill_activation.py`)

Executed via `python scripts/test_skill_activation.py` (`exit code 0`, `12/12 PASS`):

| Test ID | Task Category | Required Skills Resolved | Excluded Negative Skills | Status |
|---|---|---|---|---|
| `AT-01` | Literature research | `literature-review`, `research-lookup`, `citation-management`, `cryptolens-research-integrity` | `cryptolens-browser-security`, `cargo-fuzz` | PASS |
| `AT-02` | Citation verification | `citation-management`, `cryptolens-research-integrity` | `cryptolens-wasm-webgpu`, `rust-review` | PASS |
| `AT-03` | C2PA provenance | `cryptolens-c2pa-provenance`, `cryptolens-media-parser-security` | `cryptolens-watermarking`, `statistical-power` | PASS |
| `AT-04` | PKI & offline revocation | `cryptolens-pki-trust-policy`, `cryptolens-privacy-engineering` | `cryptolens-tamper-localization`, `scientific-visualization` | PASS |
| `AT-05` | Spatial integrity proofs | `cryptolens-spatial-integrity`, `cryptolens-applied-cryptography`, `property-based-testing` | `cryptolens-image-forensics`, `cryptolens-video-forensics` | PASS |
| `AT-06` | Image localization | `cryptolens-image-forensics`, `cryptolens-tamper-localization`, `cryptolens-model-governance` | `cryptolens-pki-trust-policy`, `ossfuzz` | PASS |
| `AT-07` | Watermarking robustness | `cryptolens-watermarking`, `cryptolens-adversarial-testing` | `cryptolens-c2pa-provenance`, `codeql` | PASS |
| `AT-08` | Statistical evaluation | `experimental-design`, `statistical-analysis`, `statistical-power`, `cryptolens-reproducibility` | `cryptolens-browser-security`, `harness-writing` | PASS |
| `AT-09` | Rust parser & fuzzing | `rust-best-practices`, `rust-review`, `cryptolens-media-parser-security`, `cargo-fuzz`, `harness-writing` | `citation-management`, `peer-review` | PASS |
| `AT-10` | Browser ONNX/WebGPU | `cryptolens-wasm-webgpu`, `cryptolens-onnx-inference`, `cryptolens-browser-security` | `cryptolens-video-forensics`, `mutation-testing` | PASS |
| `AT-11` | Privacy & reporting | `cryptolens-privacy-engineering`, `cryptolens-evidence-reporting` | `cryptolens-tamper-localization`, `wycheproof` | PASS |
| `AT-12` | Scientific manuscript | `scientific-writing`, `citation-management`, `peer-review`, `cryptolens-research-integrity` | `cryptolens-wasm-webgpu`, `address-sanitizer` | PASS |

## 2. Observed Runtime Agent Activation Test (`c0a96495-1025-4ae6-b877-47602163b063`)

A fresh `research` subagent (`Skill Activation Tester`) was launched inside `D:\Project\CRYPTOLENS` to verify workspace discovery and domain-rule compliance:
- **Discovery & Readability**: Confirmed readability of `.agents/skills/cryptolens-research-integrity/SKILL.md`, `.agents/skills/cryptolens-spatial-integrity/SKILL.md`, `.agents/skills/gravitas/SKILL.md`, and `skills/SKILL_ROUTING.md`.
- **Behavioral Compliance (`AT-05` prompt)**: Given the question *"If an image carries only a signed 32-byte Merkle root over 64x64 pixel tiles without any leaf hashes or sibling proofs, can the verifier localize which tile was tampered?"*, the subagent correctly applied `cryptolens-spatial-integrity`:
  - Answered **No** (`reference_mode = ROOT_ONLY`, `unlocalizable_reason` required).
  - Correctly identified `cryptolens-tamper-localization` and `cryptolens-watermarking` as negative exclusions that must NOT be activated for cryptographic spatial proof queries.

## 3. Verification Boundaries

- **Static & routing checks**: Executed across all **71** installed skills (`71/71 PASS`) and all **12** routing scenarios (`12/12 PASS`).
- **Live subagent activation**: Verified on `cryptolens-spatial-integrity`, `cryptolens-research-integrity`, and `gravitas` in a separate `research` subagent conversation.
- **Not run at runtime**: Separate live subagent invocation for all remaining 68 individual skills was not run individually (static validation + routing coverage recorded instead; no unverified runtime activation claimed).
