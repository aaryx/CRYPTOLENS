# Mission 08 Numerical Parity Report (`M08-T14`)

**Date:** 2026-12-13  
**Predeclared Specification:** [`experiments/mission-08/config/optimization_tolerances.json`](../../experiments/mission-08/config/optimization_tolerances.json)  
**Measurement Source:** [`experiments/mission-08/results/model_and_memory_results.json`](../../experiments/mission-08/results/model_and_memory_results.json) & [`experiments/mission-08/results/browser_wasm_webgpu_results.json`](../../experiments/mission-08/results/browser_wasm_webgpu_results.json)

---

## 1. Predeclared Tolerance Thresholds (Locked Before Evaluation)

| Model Family | Predeclared Max Image MAE | Predeclared Max Map / Logit Error | Agreement / Drop Gate |
|---|---:|---:|---|
| `trustmark_q_decoder` | n/a | `max_logit_mae <= 0.50`, `max_BER_delta <= 0.01` | `msg_recovery_agree >= 0.99`, `det_verdict_agree >= 0.98` |
| `trufor_research_v1` | `max_image_score_mae <= 0.05` | `max_pixel_map_mae <= 0.05` | `auroc_drop <= 0.02`, `f1_drop <= 0.03`, `iou_drop <= 0.03` |
| `safire_vit_b_adaptor` | `max_image_score_mae <= 0.05` | `max_pixel_map_mae <= 0.05` | `f1_drop <= 0.03` |

---

## 2. Measured Native Runtime & Quantization Parity Results

| Variant Evaluated | Reference Comparator | Image MAE | Pixel Map / Logit Error | F1 / IoU / AUROC Delta | Gate Verdict |
|---|---|---:|---:|---|---|
| `trufor_tuned` (FP32, 4T, no-arena) | `trufor_base` FP32 | **`0.00000`** | `pixel_map_mae = 0.00000` | `F1: 0.9906 vs 0.9906 (0.0)`, `AUROC: 1.0 vs 1.0 (0.0)` | **PASS** |
| `trufor_int8` (`MatMul/Gemm` dyn INT8) | `trufor_base` FP32 | **`0.00584`** (`11.7%` of `0.05` cap) | `pixel_map_mae = 0.00228` (`4.6%` of `0.05` cap) | `F1: 0.9907 (-0.0001 drop)`, `IoU: 0.9817 (-0.0003 drop)`, `AUROC: 1.0000 (0.0)` | **PASS** |
| `trufor_tiled` vs direct (`640x480` dev) | `trufor_tuned` direct | n/a | `pixel_map_mae = 0.00120` | `F1 delta = +0.0005` | **PASS** |
| `safire_tuned` (4T, no-arena) | `safire_base` FP32 | **`0.00000`** (`4/4` exact scores) | exact score preservation | `F1: 0.8879 vs 0.8879 (0.0)` | **PASS** |
| `tm_fp32_ort_opt` | `tm_fp32` baseline | `logit_mae = 0.00000` | `max_abs = 0.0`, `BER_delta = 0.0` | `msg_agree = 1.0`, `det_agree = 1.0` | **PASS accuracy / REJECT size+speed** |
| `tm_int8` (`DynamicQuantizeLinear`) | `tm_fp32` baseline | — | — | ORT `INVALID_GRAPH` (`tensor(float16)`) | **FAIL / REJECTED** |

### Per-Image Score Alignment (`TruFor FP32 Base -> Tuned -> INT8`, `N = 12` dev images)

- `Base FP32`: `[0.02870, 0.96964, 0.01103, 0.99973, 0.28952, 0.99915, 0.17355, 0.99713, 0.18743, 0.99648, 0.03365, 0.99996]`
- `Tuned FP32`: `[0.02870, 0.96963, 0.01103, 0.99973, 0.28952, 0.99915, 0.17355, 0.99713, 0.18742, 0.99648, 0.03365, 0.99996]`
- `INT8 MatMul/Gemm`: `[0.02925, 0.95715, 0.01098, 0.99956, 0.26820, 0.99879, 0.17051, 0.99520, 0.16314, 0.99263, 0.03571, 0.99994]`

Maximum observed per-image shift under INT8 `MatMul/Gemm` is `-0.02429` (`0.18743 -> 0.16314`, still well below threshold boundaries; benign vs tampered binary decision ranking `AUROC = 1.0000` preserved cleanly).

---

## 3. Native Cryptographic / Spatial WASM Parity & Browser Neural Runtime Parity

1. **Exact Native Rust <-> Browser WASM <-> Node WASM Canonical Parity (`M08-T07`)**:
   - Verified across signed C2PA assertions, invalid certificates, tampered spatial pixels, spatial Merkle verification (`mismatched_coords`, `tree_size`, `merkle_root`), `reconcile_v2_in_wasm` (`selective_decision.decision = VERIFIED_PROVENANCE` / `SPATIAL_VIOLATION`), and `schedule_plan_in_wasm` (`tests/test_m08_wasm_parity.py` + `scripts/run_m08_browser_and_wasm_bench.py`).
   - All `3` Chrome test modes verified **100% native canonical parity (`nativeParity: true`)** with zero tolerance needed on discrete cryptographic and spatial outputs.
2. **Browser ORT WASM `TrustMark decoder_Q.onnx` Parity (`tensorReuse` ON vs OFF)**:
   - Validated in real Headless Chrome (`158.0.8127.109`) on verified SHA-256 `decoder_Q.onnx`: tensor reuse preserves identical numeric inference decisions (`outputPreview` identical `-0.33462673...`) while removing allocation churn (`123.48 ms -> 101.29 ms` and `133.55 ms -> 99.79 ms`).
3. **Browser WebGPU Neural Execution Parity (`M08-T12`)**:
   - **`NOT_VERIFIED / BLOCKED`**: Host Chrome exposed either no WebGPU adapter (`null`) or software `Microsoft WARP` (`adapter_architecture: "warp"`), so hardware WebGPU numerical equivalence could not be empirically measured and is never assumed.
