# CRYPTOLENS Mission 04 — Watermarking Novelty Assessment (`M04-T02`)

**Primary Skills:** `cryptolens-research-integrity`, `scientific-critical-thinking`, `cryptolens-watermarking`

## 1. Non-Novelty Declaration (Rule 15 Compliance)
CRYPTOLENS explicitly avoids claiming novelty for:
- The underlying neural watermarking encoder/decoder networks (**TrustMark**, Adobe Research [Bui2023TrustMark]).
- The BCH error-correcting code construction (`BCH_SUPER` / `BCH_5` / `BCH_4` / `BCH_3`).
- Standard C2PA `c2pa.soft-binding` assertions and manifest recovery architectures ([C2PA Technical Spec](https://spec.c2pa.org/)).
- Classical DCT-domain spread-spectrum / QIM watermarking baselines.

## 2. Scoped Systems-Integration & Decision-Semantics Contribution
What CRYPTOLENS contributes at the **verification architecture & conflict-aware reconciliation layer** (`[PROPOSAL]` / `[VERIFIED]` implementation):
1. **Six-Layer Epistemic Separation Over Recovered Watermarks:** Explicitly disentangling (a) pixel watermark detector firing, (b) BCH ECC payload decoding success, (c) local registry locator resolution & ambiguity detection, (d) historical reference C2PA signature & PKI trust verification, (e) candidate current asset hard/spatial integrity (`spatial_proof`), and (f) calibrated false-positive / unsupported uncertainty bounds.
2. **Pre-Signing Composite Sequencing (`M04-T09`):** Formalized causal pipeline ensuring watermark embedding -> pixel finalization -> canonical spatial Merkle commitment -> C2PA soft/spatial assertion embedding -> ECDSA signing occurs without hash circularity, enabling exact localization (`ALL_TILES_INTACT` vs `SPATIAL_VIOLATION_LOCALIZED`) even alongside watermark recovery (`RECOVERED_PROVENANCE_VALIDATED`).
3. **Offline Privacy-Preserving Recovery (`M04-T08`):** Authenticated JSON/SQLite local registry resolving stripped assets via random watermark locators with **zero automatic network calls**, duplicate-locator collision rejection, and signed-digest anti-transplantation binding (`reference_asset_sha256` & `spatial_root_sha256`).
