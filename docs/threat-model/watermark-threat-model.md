# CRYPTOLENS Watermark Security & Threat Model (`M04-T04`)

**Primary Skills:** `cryptolens-watermarking`, `cryptolens-applied-cryptography`, `cryptolens-adversarial-testing`, `gravitas-highstakes`

## 1. System Actors, Assets & Trust Boundaries

- **Creator / Publisher**: Generates authorized original asset $I_0$, requests CSPRNG watermark locator embedding under explicit creator opt-in, computes canonical spatial commitment $R_0$, signs C2PA assertions with `I_0` hard-bound manifest $M_0$, and optionally registers $(locator, I_0\_hash, M_0\_hash, R_0)$ locally.
- **Watermark Encoder & Decoder**: Bounded ONNX inference sessions (`TrustMark Variant Q`, SHA-256 verified against `models/model-lock.json`) or classical frequency baseline (`cryptolens-dct-qim-v1`). Untrusted white-box public model weights (`Bui2023TrustMark`).
- **Local Provenance Registry**: Offline, network-denied repository mapping `watermark_locator` keys to authenticated historical reference bundles with anti-overwrite & collision detection.
- **Adversary**: May apply benign social recompression, geometric transforms, crops, diffusion laundering, synthetic noise, watermark removal, **watermark transplantation** (transferring residuals onto fabricated scenes), **locator spoofing / registry substitution**, or malformed tensors.

## 2. Six-Layer Verification Separation (Mandatory)

Verifier evaluation MUST keep these six observations strictly independent:
1. **Watermark Presence (`WATERMARK_DETECTED` / `WATERMARK_NOT_DETECTED`):** Statistical/BCH detector signal above calibrated threshold; carries **zero** intrinsic identity or scene truthfulness guarantee.
2. **Payload Decoding & ECC Outcome:** Valid BCH correction (`t <= max_flips`) confirms codeword consistency only (`BCH` parity check), **never cryptographic integrity**.
3. **Identifier / Locator Resolution:** Local offline lookup of `(protocol_version, namespace_id, locator_hex)`. May resolve `0` records (`IDENTIFIER_UNRESOLVED`), `1` record (`RESOLVED_SINGLE`), or `>1` records (`IDENTIFIER_AMBIGUOUS`).
4. **Recovered Historical Provenance Validation:** Independently validates the resolved manifest's C2PA signature and PKI chain against `TrustPolicyConfig`; untrusted signers yield `REFERENCE_RECORD_UNTRUSTED` (`UNTRUSTED_SIGNER`).
5. **Candidate-to-Reference Relationship:** Compares candidate byte hash, `c2pa.soft-binding` metadata, and optional spatial Merkle commitment $R_0$ (`ALL_TILES_INTACT`, `SPATIAL_VIOLATION_LOCALIZED`, `UNSUPPORTED_GEOMETRY`, or unavailable).
6. **Current Asset Integrity (`c2pa.hash.data`):** Validating a recovered manifest $M_0$ against historical $I_0$ **does NOT validate** the current candidate bytes $I'$ (`CURRENT_ASSET_BINDING_MISMATCH` if stripped/altered).

## 3. Threat Catalog (`TH-WM-01` .. `TH-WM-15`)

| ID | Threat Vector | Target Layer | Disposition & CRYPTOLENS Defense |
|---|---|---|---|
| `TH-WM-01` | Benign compression / social re-encoding degradation | Presence / Decoding | Mitigated partially by TrustMark Q + `BCH_5` (`t=5`); degrades gracefully to `WATERMARK_NOT_DETECTED` or `PAYLOAD_DECODE_FAILED` without claiming manipulation. |
| `TH-WM-02` | Adversarial removal / diffusion laundering (`An2024WAVES`) | Presence | Inherent limit of post-hoc watermarks; missing watermark NEVER equals proof of tampering (`INV-WM-02`). |
| `TH-WM-03` | False-positive random noise decoding (`FPR` blow-up) | Presence / Decoding | Negative-control calibration sets empirical FPR & validates trailing ECC zero-padding bits (`datalayer.py` padding check). |
| `TH-WM-04` | Payload bit-corruption beyond BCH bound | Decoding | ECC returns `PAYLOAD_DECODE_FAILED` (`bitflips == -1`); corrupted bits cannot drive registry lookups. |
| `TH-WM-05` | Short-locator birthday collision (`2^-48` / `2^-32`) | Registry | Unique `(protocol_ver, namespace, locator)` index **never silently overwrites**; ambiguity returns `IDENTIFIER_AMBIGUOUS` surfacing all matching candidates. |
| `TH-WM-06` | Identifier / soft-binding substitution attack | Registry / Policy | Registry records store SHA-256 digests (`reference_asset_sha256`, `manifest_sha256`, optional `spatial_root_sha256`); policy preserves `WATERMARK_PROVENANCE_CONFLICT` if active C2PA disagrees with watermark locator. |
| `TH-WM-07` | Watermark replay or cross-image residual transplantation (`TH-10`) | Policy / Spatial | Open-source weights allow residual extraction & injection onto arbitrary photos; surfaced explicitly via limitations + `CF-01`/`CF-02`/spatial verification against recovered `R_0` where available. |
| `TH-WM-08` | Multiple embedded watermarks / residual stacking | Decoder / Registry | Unknown secondary models unsupported (`WATERMARK_ANALYSIS_UNAVAILABLE`); multiple registry candidates surface `IDENTIFIER_AMBIGUOUS`. |
| `TH-WM-09` | Tampered or unsigned local registry entry injection | Registry | Strict JSON Schema Draft 2020-12 validation, embedded manifest hash verification, and live re-execution of native `c2pa` signature check on recovered manifest bytes before trusting any record. |
| `TH-WM-10` | Untrusted / expired signer inside recovered historical manifest | PKI Trust | Evaluated identically through offline `TrustPolicyConfig` -> `UNTRUSTED_SIGNER`. |
| `TH-WM-11` | Automatic remote manifest / OCSP egress leak during lookup | Privacy (`TB-5`) | Local-only registry with `remote_manifest_fetch = false`, `ocsp_fetch = false`. |
| `TH-WM-12` | Persistent tracking / cross-platform user linkability | Privacy | Watermark ID embedding prohibited unless creator gives explicit opt-in flag (`creator_opt_in = true`); no PII/GPS/usernames in payload bits or registry labels. |
| `TH-WM-13` | Unsupported watermark schema/version or model backend | Operational | Explicit `UNSUPPORTED` status; fail-closed (`version not in {0,1,2,3}`). |
| `TH-WM-14` | Supply-chain model weight substitution / `CWE-502` pickle exploit | Model Governance | Strict `.onnx` only; mandatory SHA-256 verification against `models/model-lock.json` before `InferenceSession` initialization; reject `../` `external_data`. |
| `TH-WM-15` | Memory exhaustion / NaN / oversized tensor DoS | Parser / Runtime | Pre-decode bounds (`24M` px, `64 MiB`), strict non-finite logit guards (`NaN`/`Inf` -> `FAILED`), downsize cap matching TrustMark `1600px` ceiling. |
