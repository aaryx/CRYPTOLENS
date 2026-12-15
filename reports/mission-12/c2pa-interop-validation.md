# CRYPTOLENS — External C2PA Interoperability Validation (`M12-T12`)

- **Skills Applied:** `cryptolens-c2pa-provenance`, `cryptolens-pki-trust-policy`, `cryptolens-media-parser-security`, `cryptolens-privacy-engineering`
- **Evaluator Binary:** `target/release/cryptolens.exe verify <file> --profile fast --json` (`offline_strict`, zero trust anchors passed)
- **Dataset:** All **`40` official `contentauth/c2pa-rs/sdk/tests/fixtures`** assets (`28` JPG, `4` PNG, `4` WebP, `6` MP4 -> wait exact count: `25` JPG, `4` PNG, `5` WebP, `6` MP4 = `40` assets, verified in [`experiments/mission-12/e1_c2pa_interop_results.json`](../../experiments/mission-12/e1_c2pa_interop_results.json)).

## 1. Classification Summary Across All `40` Official Fixtures (`offline_strict`)

| CLI Outcome / Verdict (`v1.1` Schema) | Count | Representative Fixtures | Cryptographic & Security Semantics Observed |
|---|---:|---|---|
| **`untrusted_signer`** (`exit=0`) | **`14`** | `C.jpg`, `CA.jpg`, `CACA.jpg`, `CACAE-uri-CA.jpg`, `CA_ct.jpg`, `CIE-sig-CA.jpg`, `C_with_CAWG_data.jpg`, `adobe-20220124-E-clm-CAICAI.jpg`, `boxhash.jpg`, `exp-test1.png`, `legacy_ingredient_hash.jpg`, `ocsp.jpg`, `ocsp_with_assertion.jpg`, `update_manifest.jpg` | Signature mathematically validated (`claim_signature_valid=true`, `content_binding_status=intact`, `ocsp.skipped` under `offline_strict`); rejected from `verified` cleanly because user did not supply `c2pa-rs` test root anchors. (`median ~23 ms`) |
| **`no_cryptographic_provenance`** (`exit=0`) | **`10`** | `IMG_0003.jpg`, `P1000827.jpg`, `cloud.jpg`, `cloudx.jpg`, `earth_apollo17.jpg`, `libpng-test.png`, `libpng-test_with_url.png`, `no_manifest.jpg`, `sample1.png`, `thumbnail.jpg` | Unsigned fixtures plus **remote-manifest URL fixtures (`cloud.jpg`, `cloudx.jpg`, `libpng-test_with_url.png`)** properly blocked from phoning home under `offline_strict`. (`~13–15 ms`) |
| **`cryptographic_integrity_failure`** (`exit=0`, `fail-closed` unless `--fail-on-integrity-violation`) | **`4`** | `E-sig-CA.jpg`, `XCA.jpg`, `no_alg.jpg`, `prerelease.jpg` | Detected broken claim signatures / content bindings deterministically (`13.7–20.6 ms`). |
| **Unsupported Container / Policy Guard (`CLI_REJECT_EXIT_3`)** | **`10`** | `mars.webp`, `sample1.webp`, `test.webp`, `test_lossless.webp`, `test_xmp.webp`, `polyglot_signed.jpg`, `dashinit.mp4`, `legacy.mp4`, `video1.mp4`, `video1_no_manifest.mp4` | Fail-closed rejection of `webp` (`5`), trailing-EOI polyglot JPEG (`polyglot_signed.jpg`), missing-`mdat` DASH init (`dashinit.mp4`), and non-monolithic-H.264/audio-only `c2pa-rs` sample MP4s (`UNSUPPORTED_NO_VIDEO_TRACK`). |
| **Resource Limit Enforcement (`CLI_REJECT_EXIT_5`)** | **`2`** | `BigBuckBunny_320x180.mp4`, `nested_moov_1000.mp4` | Bounded parser caught `27,949 > 18,000` sample-count cap (`76.3 ms`) and `BMFF nesting depth 17 > 16` bomb (`13.0 ms`) without crash or excessive allocation. |

## 2. Explicit Interoperability Limitations Observed (`M12-T12`)
1. **`video1.mp4`, `legacy.mp4`, `dashinit.mp4` Rejection (`UNSUPPORTED_NO_VIDEO_TRACK` / `mdat=false`):** CRYPTOLENS enforces a bounded monolithic primary H.264/AVC video contract (`cryptolens-video`), so DASH init segments (`dashinit.mp4`) and legacy/multi-codec test MP4s in `c2pa-rs` are rejected as `UNSUPPORTED_MEDIA` rather than partially verified.
2. **WebP Exclusion:** All `5` `c2pa-rs` WebP test fixtures fail closed cleanly (`UNSUPPORTED_MEDIA: webp`) matching frozen product scope (`M10-T03`).
