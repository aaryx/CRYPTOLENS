# CRYPTOLENS Preliminary Threat Model

## 1. Assets, Actors & Trust Boundaries

- **Protected Assets**: Verified media integrity state, cryptographic evidence receipts, local PKI trust-list bundle, cached verified ONNX weights, user privacy (IP address, inspected file identity, EXIF GPS, local paths).
- **Actors**:
  - *Honest Creator / Publisher*: Signs or watermarks media legitimately.
  - *Adversary (Forger / Propagandist)*: Manipulates media, strips/forges manifests, transplants watermarks, or supplies malformed files.
  - *Verifier User (Journalist / Investigator / Citizen)*: Runs CRYPTOLENS offline on untrusted media.
- **Trust Boundaries**:
  1. `TB-1 (Media Ingestion Boundary)`: Untrusted file bytes -> Bounded parser / decoder.
  2. `TB-2 (Cryptographic & PKI Boundary)`: Untrusted JUMBF/COSE/X.509 bytes -> Crypto verifier + local trust policy.
  3. `TB-3 (Model Artifact Boundary)`: External `.onnx` weights -> SHA-256 verifier + safe runtime.
  4. `TB-4 (Browser Extension Boundary)`: Webpage DOM / content script -> Offscreen/Worker WASM runtime -> Sanitized UI.
  5. `TB-5 (Network Boundary)`: Local verifier -> Zero outbound traffic by default (`strict_offline`).

## 2. Comprehensive Threat Classification Matrix

| Threat ID | Threat Scenario | Disposition | Technical Mechanism & Boundary |
|---|---|---|---|
| `TH-01` | **Manifest stripping** | **Detected as `ABSENT_PROVENANCE` (Unresolved Attribution)** | Cannot prevent stripping in the wild; prevents false safety/tampering claims via Rule 7 + optional soft-binding fallback (`C2`). |
| `TH-02` | **Manifest replacement (attacker re-signs with own key)** | **Mitigated (if PKI untrusted) / Partially Mitigated** | Unknown/self-signed certs rejected as `UNTRUSTED_SIGNER`; legitimate re-signing by compromised/malicious CA-backed cert remains a residual risk (`TH-20`). |
| `TH-03` | **Unauthorized pixel/byte modification after signing** | **Mitigated (Cryptographically Detected)** | Hard bindings (`c2pa.hash.data` / BMFF / tile Merkle) fail immediately (`INTEGRITY_VIOLATION`). |
| `TH-04` | **Exclusion-range / trailing-byte bypass** | **Mitigated** | Strict parser verifies hash exclusions cover *only* the `c2pa` JUMBF box; flags trailing data after `EOI`/`IEND`. |
| `TH-05` | **Credential / signing-key compromise** | **Partially Mitigated** | Requires fresh trust-list/OCSP + `RFC 3161` timestamp prior to revocation; **offline mode cannot detect post-bundle revocation** (`REVOCATION_UNCHECKED_OFFLINE`). |
| `TH-06` | **Malicious / forged `signingTime` header** | **Mitigated** | Unauthenticated COSE `signingTime` ignored; only verified `RFC 3161` TSA tokens bind signing time. |
| `TH-07` | **Untrusted signing entities / wrong EKU** | **Mitigated** | Strict `RFC 5280` path, EKU (`documentSigning`), and pinned C2PA trust-list enforcement. |
| `TH-08` | **Stale trust-list / offline revocation blindness** | **Detected & Surfaced (Partially Mitigated)** | Policy stamps trust-list age and downgrades trust verdict to `PROVISIONAL_OFFLINE` when freshness threshold is exceeded. |
| `TH-09` | **Watermark removal / diffusion laundering** | **Unresolved (Inherent Watermark Limit)** | Diffusion regeneration defeats robust watermarks (`An2024WAVES`); CRYPTOLENS avoids equating missing watermarks with authenticity. |
| `TH-10` | **Watermark transplantation (forging benign ID onto fake)** | **Partially Mitigated** | Mitigated when paired with semantic soft-binding hash check (`c2pa.soft_binding` perceptual match) or `Integrity Clash` detection; vulnerable if watermark ID is trusted blindly. |
| `TH-11` | **Reference substitution (spatial proofs)** | **Mitigated** | Signed reference manifest / Merkle root must bind unique `image_id` and validate against PKI trust policy. |
| `TH-12` | **Tile permutation & cross-image collage attack** | **Mitigated** | Leaf hashes domain-separated and bound to `(image_id, width, height, row, col)`. |
| `TH-13` | **Malformed media (JPEG/PNG/MP4 parser exploits)** | **Mitigated** | Pure-Rust bounded parsing, checked arithmetic (`wasm32` `usize`), `zTXt` inflation caps, `cargo-fuzz` harnesses (Linux/WSL2). |
| `TH-14` | **Resource exhaustion (decompression bombs / OOM)** | **Mitigated** | Pre-allocation `MAX_TOTAL_PIXELS`, `MAX_FILE_BYTES`, `MAX_EXTRACTED_FRAMES`, worker timeouts. |
| `TH-15` | **Malicious model artifacts (`CWE-502` pickle / traversal)** | **Mitigated** | Ban `.pt`/`.pth` in runtime; enforce SHA-256 verification + `.onnx`/`.safetensors` + reject external-data `..` paths. |
| `TH-16` | **Local evidence tampering (post-analysis receipt edits)** | **Detected** | Canonicalized receipt (`RFC 8785` JCS) + SHA-256 input digest + optional local receipt signature. |
| `TH-17` | **Untrusted browser content / metadata XSS** | **Mitigated** | MV3 strict CSP (`'self'`), `activeTab`, schema-validated worker messaging, `textContent`-only DOM rendering of untrusted C2PA/EXIF strings. |
| `TH-18` | **Remote-manifest / OCSP/AIA privacy leakage & SSRF** | **Mitigated** | `strict_offline` default blocks all embedded `dcterms:provenance`, AIA, OCSP, and soft-binding outbound fetches. |
| `TH-19` | **Misinterpretation of forensic heatmaps / scores** | **Partially Mitigated** | Explicit `INDETERMINATE` abstention, calibrated confidence, non-cryptographic labels, and separation of observations from conclusions. |
| `TH-20` | **Legitimately re-signed manipulated content / "liar's capture"** | **Unresolved (Out of Cryptographic Scope)** | A trusted camera or authorized editor signing a staged scene or an edited asset without recording accurate provenance assertions cannot be disproved by PKI alone (`Rule 6`); passive anomalies may flag contradictions (`CONFLICTING_EVIDENCE`) but cannot prove ground truth. |

## 3. Mission 02 AXIOMA Verification & Hardening Updates

- **Parent-Ingredient Tamper Hiding (`TH-02` / `ADV-29`)**: Empirical testing of `29_corrupted_parent_manifest.jpg` demonstrated that `c2pa-rs 0.92.5` active-manifest status alone can report valid outer claim signatures even when a parent `ingredient` carries broken `validation_results` or `ingredientDeltas`. Mitigated in `cryptolens-provenance` (`graph.rs` + `c2pa_adapter.rs`) by traversing `Ingredient::validation_results()` and emitting `c2pa-ingredient-history-failure`, `warnings[]`, and graph limitations (`limitations[]`).
- **OS-Level Offline Privacy Canary (`TH-18`)**: Verified via loopback HTTP server (`experiments/native-privacy/run_native_offline_canary.py`) that compiled `cryptolens-fixtures.exe` emits `0` outbound HTTP requests on AIA-OCSP (`13_aia_ocsp_ref.jpg`) and remote-manifest (`39_remote_manifest_ref.jpg`) fixtures.
- **Transitive Dependency Risk (`RUSTSEC-2023-0071`)**: `cargo audit` / `cargo deny check` flagged transitive `rsa v0.9.10` (`c2pa_raw_crypto 0.3.0`, Marvin Attack timing side-channel). Retained un-suppressed (`deny.toml` `ignore = []`); CRYPTOLENS avoids generating or using RSA private keys (`SigningAlg::Es256` ECDSA P-256 only), while RSA signature verification in third-party C2PA manifests inherits upstream timing exposure.
- **Windows ASan / `cargo-fuzz` Platform Constraint (`TH-13`)**: `libfuzzer-sys` / ASan harnesses live in `fuzz/` for Linux/WSL2 CI; broken WSL2 Debian on host remained untouched, with interim assurance via `proptest` (256 cases/property), 1,000-case deterministic byte mutation, and 30/30 mutation kill score under `#![forbid(unsafe_code)]` (`cryptolens-*` crates).

## 4. Mission 03 SPATIUM Spatial Integrity Hardening Updates

- **Spatial Protocol Threat Model (`TH-11`, `TH-12`)**: Formalized 16 spatial attacks (tile substitution, reordering, coordinate/dimension/tree-size spoofing, empty-path root-as-leaf attack, sidecar substitution, cross-image replay, unsigned/broken reference acceptance) in [spatial-integrity-threat-model.md](file:///d:/Project/CRYPTOLENS/docs/threat-model/spatial-integrity-threat-model.md) with explicit invariants `INV-SP-01..09`.
- **Signed C2PA Spatial Reference Separation (`M03-T08`)**: [spatial_c2pa.rs](file:///d:/Project/CRYPTOLENS/crates/cryptolens-provenance/src/spatial_c2pa.rs) binds pixel commitments prior to JUMBF signing (avoiding circular hashing), rejects broken/corrupted signed references (`spatial-reference-invalid`) before evaluating tile proofs, rejects substituted selective or full sidecars via `commitment` equality + `proof_bundle_digest_sha256` (`spatial-sidecar-substitution`), and forces untrusted reference signers to surface `UNTRUSTED_SIGNER` (`INV-SP-06`).
- **Pre-Decode Container Bounds & Non-Preempted Uncertainty (`TH-14`)**: `canonicalize_image_bytes` enforces pre-decode PNG `IHDR` / JPEG `SOF` bounds (`24,000,000` pixels, `96 MiB` RGBA8, `acTL` APNG rejection) using `#![forbid(unsafe_code)]`; `ROOT_ONLY` failures emit `ROOT_ONLY_BROKEN_UNLOCALIZABLE` and unqueried tiles remain `UNKNOWN_REGION`.
- **WASM / Optimization Build Hazard Identified (`M03-T14`)**: Enabling `[profile.release] strip = true` on `wasm32-unknown-unknown` removes custom `target_features` metadata sections, causing cached `wasm-opt` failures (`memory.copy` disallowed); resolved by using `wasm-pack --no-opt` or retaining `target_features` metadata cleanly.

## 5. Mission 04 SIGNUM Watermarking & Soft-Binding Hardening Updates

- **Supply-Chain & `CWE-502` Elimination (`TH-15` / `TB-3`)**: Rather than executing unverified PyTorch pickle `.ckpt`/`.pth` files, CRYPTOLENS consumes Adobe `adobe/trustmark` (`4c60b9fdb412`, MIT code + weights) pre-exported Opset 17 ONNX models (`encoder_Q.onnx`, `decoder_Q.onnx`, `external_data_used: false`) pinned via SHA-256 in `models/model-lock.json` with lockfile root-containment validation (`CWE-22`).
- **Watermark Transplantation & Locator Substitution (`TH-10`)**: White-box transplantation experiments proved that embedding a victim locator onto an unrelated spliced canvas preserves ECC decoding (`WATERMARK_DETECTED`), confirming Rule 9 and motivating `INV-WM-01`, `INV-WM-04`, and `CF-07_WATERMARK_C2PA_LOCATOR_MISMATCH`. Combining watermark lookup with `cryptolens-spatial` exposed `16/16` altered tiles on the transplanted frame.
- **Registry Poisoning, Overwrites & Ambiguity (`TH-10` / `TH-16`)**: `OfflineProvenanceRegistry` rejects path traversal (`CWE-22`), requires `creator_opt_in=True` (`INV-WM-08`), verifies per-record canonical JSON `record_sha256` + on-disk `manifest_sha256`, prevents silent overwrites (`overwrite prevented` unless `allow_ambiguity_append=True`), surfaces `IDENTIFIER_AMBIGUOUS` (`INV-WM-06`), and re-verifies recovered historical manifests strictly offline under `c2pa-python` trust policy (`INV-WM-04`).
- **Diffusion / Heavy Geometric Attack Boundary (`TH-09`)**: Robustness testing across `16` transformation families (`54` conditions) confirmed TrustMark Q survived `47/54` conditions vs. `19/54` for the Classical DCT-QIM baseline, failing predictably under severe cropping (`60%` center, `70%` corner), unsearched rotations (`>= 5 deg`), and heavy Gaussian noise (`sigma >= 18`)—preserving Rule 7 / `INV-WM-02` (`WATERMARK_NOT_DETECTED` never implies tampering).

## 6. Mission 05 SPECTRA Passive Forensics & Four-Signal Hardening Updates

- **Zero-Pickle SafeTensors-to-ONNX Pipeline (`TH-15` / `CWE-502`)**: Both `trufor-research-v1.onnx` (`275.7 MB`, GRIP-UNINA Nonprofit Only) and permissive `safire-encoder-v1.onnx` + `safire-decoder-v1.onnx` (`Apache-2.0` / `CC-BY-4.0`) were converted strictly from SHA-256-verified `.safetensors` archives in isolated `.conv_venv`, leaving zero `torch.load` / `.pth` deserialization in the runtime `.venv` and rejecting `.onnx.data` sidecars or `CWE-22` path traversal cleanly (`OfflineForensicOnnxBackend`).
- **License Isolation Guard (`M05-T03`, `sharp-edges`)**: `OfflineForensicOnnxBackend(allow_research_models=False)` fails closed (`RESEARCH_ONLY_LICENSE_BLOCKED`) whenever callers request `trufor-research-v1` without explicit opt-in, protecting permissive OSS builds against non-commercial weight contamination.
- **Registry Signing Binding Remediation (`M05-T01` / `SEC-M05-01`)**: `OfflineProvenanceRegistry.verify_recovered_record` now requires active-manifest signed `c2pa.soft-binding` agreement rather than relying solely on attacker-replaceable local `record_sha256` / `manifest_sha256` digests.
- **Adversarial Passive Evasion & Geometric False Positives (`TH-19`, `Rule 8`)**: Empirical stress testing across `20` perturbation families proved Gaussian blur (`sigma=1.5`) drops TruFor manipulated scores (`0.723 -> 0.527`) alongside learned reliability (`0.966 -> 0.814`), while benign `5 deg` bilinear rotation elevates authentic false-positive scores (`0.268 -> 0.816`)—reinforcing `ABSTAIN_LOW_RELIABILITY`, `CF-03`, and `CF-08` so statistical anomalies never masquerade as cryptographic fact.


