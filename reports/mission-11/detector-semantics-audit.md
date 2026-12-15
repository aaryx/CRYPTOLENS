# Mission 11 BASTION — Detector Execution Semantics Audit (`M11-T06`, `M11-T07`)

## 1. Defect Diagnosed

In `cryptolens.audit_report.v1`, native Rust (`verify.rs`), Python (`product/__init__.py`), and TypeScript (`audit_adapter.ts`) collapsed distinct epistemic states into `"missing"` (e.g., an unexecuted ONNX TrustMark decoder and an unrequested spatial proof both emitted `status: "missing"`) and omitted an explicit machine-readable `executed` boolean. Native video verification without frame decoding reported `status: "inconclusive"` alongside `frame_coverage_ratio: 0.0`.

## 2. `cryptolens.audit_report.v1.1` Contract (`schemas/audit-report.v1.1.schema.json`)

Every detector card (`proactive_watermarks`, `spatial_forensics`, `temporal_forensics`) now strictly requires:
- `"executed": boolean` (`true` iff the detector algorithm actually ran on media/pixels/frames)
- `"status"` restricted to 10 unambiguous Draft 2020-12 enum states:
  `not_requested`, `not_executed`, `unsupported`, `resource_limited`, `model_unavailable`, `execution_failed`, `executed_no_detection`, `executed_detected`, `inconclusive`, `authenticated_mismatch`.

| Surface / Scenario | `proactive_watermarks` | `spatial_forensics` | `temporal_forensics` |
|---|---|---|---|
| **Native CLI (Image, no spatial proof)** | `not_executed` (`executed: false`) | `not_requested` (`executed: false`) | `unsupported` (`executed: false`) |
| **Native CLI (Image + matching spatial proof)** | `not_executed` (`executed: false`) | `executed_no_detection` (`executed: true`) | `unsupported` (`executed: false`) |
| **Native CLI (Image + spatial splice mismatch)** | `not_executed` (`executed: false`) | `authenticated_mismatch` (`executed: true`) | `unsupported` (`executed: false`) |
| **Native CLI (MP4 metadata + C2PA only)** | `not_executed` (`executed: false`) | `unsupported` (`executed: false`) | `not_executed` (`executed: false`, `frame_coverage_ratio: null`) |
| **Browser Worker (MP4 WebCodecs, 6/6 frames clean)** | `not_executed` (`executed: false`) | `unsupported` (`executed: false`) | `executed_no_detection` (`executed: true`, `calibrated_video_score: null`) |

Verified across `bastion_p0_tdd.rs`, `test_m11_bastion_security_and_properties.py` (including negative schema rejection of legacy `"missing"` and omitted `"executed"`), `test_m10_product_and_parity.py`, and Playwright Chromium MV3 E2E (`schema_version: "cryptolens.audit_report.v1.1"`).
