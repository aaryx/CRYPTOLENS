# Mission 11 BASTION — Cross-Surface Differential Verification (`M11-T29`)

**Harness:** `scripts/run_m11_differential_and_endurance.py` (`reports/mission-11/differential-verification-results.json`) + `tests/test_m10_product_and_parity.py` + `tests/test_m08_wasm_parity.py` + `tests/test_m09_video_c2pa_and_bmff.py`.

| Differential Case | Native CLI (`cryptolens.exe`) | Python Bridge (`build_python_unified_audit_report`) | Contract & Schema Result |
|---|---|---|---|
| `diff_clean_png` | exit `0`, `provenance=missing`, `schema=v1.1` | `provenance=missing`, `schema=v1.1` | **EXACT MATCH** (`calibrated_video_score=null`) |
| `diff_signed_jpg_strict_untrusted` | exit `0`, `provenance=inconclusive` | `provenance=inconclusive` | **EXACT MATCH** (`schema=v1.1` valid) |
| `diff_signed_jpg_research` | exit `0`, `provenance=valid` | `provenance=valid` | **EXACT MATCH** (`schema=v1.1` valid) |
| `diff_tampered_jpg` | exit `0`, `provenance=invalid` | `provenance=invalid` | **EXACT MATCH** (`schema=v1.1` valid) |
| `diff_signed_mp4_with_ca` | exit `0`, `provenance=valid`, `calibrated_video_score=null` | `provenance=valid`, `calibrated_video_score=null` | **EXACT MATCH** (`schema=v1.1` valid) |
| `diff_truncated_mp4` | exit `3` (`MalformedMedia`) | Fails closed on malformed MP4 | **EXACT FAIL-CLOSED MATCH** |
