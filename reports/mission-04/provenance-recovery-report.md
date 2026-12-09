# CRYPTOLENS Mission 04 — Offline Provenance Recovery & Creator Signing Report (`M04-T08`, `M04-T09`)

**Primary Skills:** `cryptolens-c2pa-provenance`, `cryptolens-watermarking`, `cryptolens-privacy-engineering`, `cryptolens-pki-trust-policy`, `cryptolens-spatial-integrity`

## 1. Combined 13-Step Hybrid Creator Signing Results ([hybrid_signing_results.json](../../experiments/hybrid-creator-signing/hybrid_signing_results.json))

| Mode Evaluated | C2PA Trusted | Watermark Preserved | Spatial Integrity Axis | Combined Rust CLI Verdict |
|---|---|---|---|---|
| **1. Watermark-Only** | N/A (`false`) | `true` (`1fa14458a8f8`) | N/A | N/A (Soft binding only) |
| **2. C2PA-Only** | `true` (`[]` failures) | N/A | N/A | N/A |
| **3. Spatial-Only** | N/A | N/A | `ALL_TILES_INTACT` (`16/16`) | N/A |
| **4. Watermark + C2PA** (`c2pa.soft-binding` + `c2pa.watermarked`) | `true` (`[]` failures) | **`true`** | N/A | N/A |
| **5. Full Hybrid (`Watermark + C2PA + Spatial`)** | **`true`** | **`true`** | **`ALL_TILES_INTACT` (`16/16`)** | **`VERIFIED_PROVENANCE`** |

- **Non-Circular Order Verified:** Computing spatial commitments strictly *after* TrustMark Q embedding and pixel encoding (`ref_id = sha256(wm_pixels)`) and *before* C2PA JUMBF signing ensured JUMBF insertion left all 16 tile Merkle leaves (`64x64` tiles over `256x256`) and TrustMark ECC packets 100% intact.
- **Key Hygiene:** Ephemeral ECDSA P-256 keys (`cryptography`) generated solely in temporary run memory (`private_keys_persisted: 0`).

## 2. Offline Stripped-Asset Provenance Recovery

- Stripped all C2PA JUMBF metadata from the Full Hybrid PNG and re-encoded as **JPEG `Q=90`**.
- **Decoder Outcome:** `OfflineTrustMarkOnnxBackend` recovered `1fa14458a8f8` (`detected: true`) cleanly with zero network requests.
- **Registry Resolution (`OfflineProvenanceRegistry`):** `RESOLVED_SINGLE` -> independently validated recovered manifest signature against pinned research CA -> `RECOVERED_PROVENANCE_VALIDATED` (`recovered_reference_sig_valid: true`) alongside **`candidate_matches_reference_bytes: false`** (`INV-WM-04` surfaced `CURRENT_ASSET_BINDING_MISMATCH`).
