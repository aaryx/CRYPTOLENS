# CRYPTOLENS — Adversarial & Transformation Robustness Report (`M07-T09`)

**Adversarial Sweep Ledger:** [`experiments/mission-07/results/adversarial_sweep_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/adversarial_sweep_results.json) (`300` real assets across `20` natural CC0 clusters $\times$ `15` transformation/attack regimes)  
**External Official C2PA Validation:** [`experiments/mission-07/results/c2pa_official_fixtures_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/c2pa_official_fixtures_results.json) (`15` `contentauth/c2pa-rs` fixtures)

---

## 1. Real-Pixel Benign & Adversarial Transformation Sweep ($N = 20$ Natural Clusters $\times$ 15 Regimes)

| Regime | Transform / Attack Type | `TrustMark Q` Detect (`>= 5.794`) | `TrustMark Q` Exact Payload | `Spatial Merkle` Intact | Classical Passive Flag (`>=0.61`) | Observed `v2` Verdict Behavior |
|---|---|---:|---:|---:|---:|---|
| `auth_png_control` | Clean PNG baseline | `1.0000` (`20/20`) | `1.0000` | `1.0000` | `0.1000` (`2/20`) | `LOW_ANOMALY_NO_PROVENANCE: 18`, `ABSTAIN: 2` *(missing C2PA/empty trusted anchor in un-signed sweep)* |
| `benign_png_reencode` | Lossless PNG re-save | `1.0000` (`20/20`) | `1.0000` | `1.0000` | `0.1000` | Identical to clean control |
| `benign_jpeg_95` | JPEG quality `95` | `1.0000` (`20/20`) | `1.0000` | `0.0000` | `0.0500` | `SPATIAL_INTEGRITY_VIOLATION: 20` *(exact pixel hash breaks under lossy JPEG)* |
| `benign_jpeg_82` | JPEG quality `82` | `0.9500` (`19/20`) | `0.9500` | `0.0000` | `0.1500` | Quantization breaks exact Merkle, WM survives `95%` |
| `benign_jpeg_60` | JPEG quality `60` | `0.7500` (`15/20`) | `0.7500` | `0.0000` | `0.2500` | `25%` WM attenuation |
| `benign_jpeg_40` | Heavy JPEG quality `40` | `0.5500` (`11/20`) | `0.5500` | `0.0000` | `0.2000` | Nearly half of WM payloads lost at Q40 |
| `benign_resize_075x` | Bicubic resize `0.75x` (`288px`) | `1.0000` (`20/20`) | `1.0000` | `0.0000` | `0.1000` | WM scale-invariant (`288px -> 256px` internal); Spatial breaks geometrically |
| `benign_brightness_108` | Brightness `1.08x` | `0.9500` (`19/20`) | `0.9500` | `0.0000` | `0.1000` | Strong WM survival |
| `benign_crop_75` | Center crop `75%` (`288px` inner) | **`0.3000` (`6/20`)** | `0.3000` | `0.0000` | `0.0500` | **Sharp spatial desync failure** without border/crop registration |
| `benign_crop_50` | Center crop `50%` (`192px` inner) | **`0.0000` (`0/20`)** | `0.0000` | `0.0000` | `0.0500` | **Total WM collapse (`0/20`)** under 50% crop |
| `trustmark_highres_1024px` | Watermark encoded & decoded on `1024px` natural pixels | `1.0000` (`20/20`) | `1.0000` | N/A | `0.0000` | **Domain Nuance:** Bicubic-upscaled natural PNG preserved WM, whereas high-frequency procedural `1024px` sine textures in M06 failed `0/4`! High-res attenuation is texture- and resampling-sensitive |
| `attack_blur_r15` | Gaussian blur (`radius = 1.5`) | `1.0000` (`20/20`) | `1.0000` | `0.0000` | **`0.0000` (`0/20`)** | **100% classical passive evasion** (`0/20`), caught `20/20` by Spatial Merkle |
| `attack_noise_sigma8` | Additive Gaussian noise ($\sigma = 8$) | `0.9000` (`18/20`) | `0.9000` | `0.0000` | `0.0500` | Mostly caught by Spatial (`20/20`), WM retains `90%` |
| `attack_splice_72px` | Cross-image `72x72` splice | `0.9500` (`19/20`) | `0.9500` | `0.0000` | `0.1000` | Classical misses `90%` (`2/20`); Spatial detects `20/20` |
| `attack_wm_transplant_spatial` | Cross-image splice inside WM carrier + Spatial ref | `1.0000` (`20/20`) | `1.0000` | `0.0000` | `0.1000` | **`SPATIAL_INTEGRITY_VIOLATION` (`20/20`) defeats watermark transplantation** |

### Empirical Security Takeaways
1. **Exact Cryptography vs. Perceptual Robustness Trade-off (Rule 9):** Lossy compression (`JPEG 95`) breaks exact SHA-256 Spatial Merkle hashes (`0/20` intact) by mathematical design, while TrustMark Q survives `100%` (`95`), `95%` (`82`), and `75%` (`60`) recompression — proving why CRYPTOLENS separates exact integrity (`SPATIAL_INTEGRITY_PROOF`) from robust soft-binding recovery hints (`WATERMARK_OUTPUT`).
2. **Crop Vulnerability of Global Watermarks:** `50%` cropping destroys `20/20` TrustMark Q detections without crop alignment.
3. **Passive Classical Evasion:** Uniform Gaussian blur (`r=1.5`) drives classical ELA/Noise detection from `10%` down to **`0/20`**, highlighting why passive heuristics alone cannot protect provenance when stripped.

---

## 2. Official `contentauth/c2pa-rs` Upstream Fixture Verification (`15` Fixtures)

Run locally via compiled Rust `target/release/cryptolens-fixtures.exe verify` cleanly (zero test-trust-list loaded, strict offline mode):
- **`cloud.jpg` (External Manifest URL):** `primary_summary = ABSTAIN`, `CRYPTOGRAPHIC_FACT = UNAVAILABLE` (strictly refuses remote manifest fetch offline).
- **`no_alg.jpg`:** `primary_summary = INVALID_PROVENANCE`, `CRYPTOGRAPHIC_FACT = FAILED`.
- **`E-sig-CA.jpg`:** `primary_summary = INVALID_PROVENANCE`, `CRYPTOGRAPHIC_FACT = INVALID`.
- **`polyglot_signed.jpg`:** Bounded container safety gate rejects (`exit_code = 1`, `FAILED_TRUNCATED_CONTAINER: JPEG stream truncated or missing EOI marker`) rather than trusting trailing polyglot data.
- **`no_manifest.jpg`, `sample1.png`, `libpng-test.png`:** `NO_PROVENANCE` (`CRYPTOGRAPHIC_FACT = ABSENT`).
- **`C.jpg`, `CA.jpg`, `CACA.jpg`, `CA_ct.jpg`, `boxhash.jpg`, `ocsp.jpg`, `update_manifest.jpg`, `exp-test1.png`:** `CRYPTOGRAPHIC_FACT = VALID` separated from `TRUST_POLICY_OBSERVATION = INVALID/UNTRUSTED` (`UNTRUSTED_SIGNER` because upstream C2PA test CAs are absent from explicit local user trust anchors).
