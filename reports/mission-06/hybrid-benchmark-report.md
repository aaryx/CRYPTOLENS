# Hybrid Evidence Fusion Pilot Benchmark Report (`M06-T10`, `M06-T11`, `M06-T14`)

**Status:** `[VERIFIED]` — Executed on the Mission 06 Cross-Signal Adversarial Casebook (`experiments/hybrid-fusion/adversarial_casebook_m06.json`: **66 scenarios** across **63 independent source clusters** spanning **26 adversarial & benign-conflict archetypes**, including real end-to-end 4-signal pixel executions). Note: Because this corpus contains controlled hybrid scenarios and synthetic end-to-end pixels, confirmatory real-world hypothesis testing remains strictly deferred to Mission 07 (`>= 150` independent natural source clusters).

---

## 1. Eight-Baseline Quantitative Comparison (`n = 66` Scenarios, `k = 63` Clusters)

Evaluated cleanly by [`experiments/hybrid-fusion/run_hybrid_ablation_pilot.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/run_hybrid_ablation_pilot.py) implementing all comparators defined upfront in [`experiments/hybrid-fusion/baselines/comparative_baselines.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/baselines/comparative_baselines.py):

| Method | MVR (95% Cluster CI) $\downarrow$ | Coverage $\uparrow$ | Selective Risk (95% CI) $\downarrow$ | Abstain Rate | Conflict Det. (95% CI) $\uparrow$ | Verified Fact Pres. $\uparrow$ | FPR $\downarrow$ | FNR $\downarrow$ | Latency/Asset (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`c2pa_only`** | `0.2879` `[0.188, 0.391]` | `0.4848` | `0.2500` `[0.118, 0.417]` | `0.5152` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` | `0.1250` | `0.0374` |
| **`spatial_only`** | `0.2424` `[0.149, 0.358]` | `0.3333` | `0.0000` `[0.000, 0.000]` | `0.6667` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` | `0.0000` | `0.0365` |
| **`watermark_only`** | `0.4091` `[0.302, 0.523]` | `0.1970` | `0.6923` `[0.400, 1.000]` | `0.8030` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0000` | `0.2250` | `0.0367` |
| **`passive_forensic_only`** | `0.4091` `[0.302, 0.523]` | `0.8333` | `0.6727` `[0.537, 0.800]` | `0.1667` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.4737` | `0.4750` | `0.0360` |
| **`simple_rule_based_fusion`** | `0.1212` `[0.058, 0.212]` | `0.6667` | `0.3182` `[0.200, 0.442]` | `0.3333` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.7500` | `0.1250` | `0.0413` |
| **`calibrated_statistical_fusion`** | `0.2879` `[0.188, 0.391]` | `0.7879` | `0.5385` `[0.404, 0.679]` | `0.2121` | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.4118` | `0.4000` | `0.0415` |
| **`cryptolens_v1_reconcile`** | `0.1970` `[0.105, 0.292]` | `0.8485` | `0.1786` `[0.086, 0.286]` | `0.1515` | `0.6429` `[0.469, 0.815]` | `1.0000` | `0.0000` | `0.0000` | `0.0806` |
| **`cryptolens_v2_nexus_abstain`** | **`0.0000`** `[0.000, 0.000]` | `0.7879` | **`0.0385`** `[0.000, 0.100]` | `0.2121` | **`1.0000`** `[1.00, 1.00]` | `1.0000` | **`0.0000`** | **`0.0500`** | `0.1268` |

---

## 2. Visual Summary

- [`experiments/hybrid-fusion/figures/ablation_comparison.png`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/figures/ablation_comparison.png)
- [`experiments/hybrid-fusion/figures/risk_coverage_tradeoff.png`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/figures/risk_coverage_tradeoff.png)

---

## 3. End-to-End Unified Four-Signal Orchestrator Benchmarks (`M06-T09`, Real Pixels)

Executed locally via `analyze_media_four_signal` on `256x256` PNG bytes (`181,187 bytes`, Ryzen 5 5600H CPU, `offline_strict = True`):

| Pipeline Mode | Total Latency (ms) | Peak Python Traced Memory (`tracemalloc`) | Per-Stage Breakdown | Final Decision |
|---|---:|---:|---|---|
| **`classical_fast`** (`C2PA` + `Spatial` + `ELA` + `Noise`) | **`94.02 ms`** | **`3.133 MB`** | Ingestion + C2PA (`23.60 ms`) + Spatial (`12.50 ms`, `SPATIAL_MISMATCH`) + Classical Passive (`56.36 ms`) | `SPATIAL_INTEGRITY_VIOLATION` |
| **`safire_cpu`** (`C2PA` + `Spatial` + `SAFIRE ONNX`) | **`19,957.39 ms`** | **`220.133 MB`** | C2PA (`21.91 ms`) + Spatial (`10.61 ms`, `SPATIAL_MISMATCH`) + SAFIRE ONNX CPU (`19,338.25 ms`, `PASSIVE_ANOMALY_OBSERVED`) | `SPATIAL_INTEGRITY_VIOLATION` |

---

## 4. Key Analytical Conclusions

1. **Elimination of Catastrophic Failures (`MVR = 0.0000`):** Across 66 adversarial scenarios, `cryptolens_v2_nexus_abstain` avoided every catastrophic misclassification, whereas `cryptolens_v1_reconcile` (`0.1970`) and naive `calibrated_statistical_fusion` (`0.2879`) failed when missing dependency-graph cycle handling, `TP-01` revoked/expired signer isolation, or `CF-01` dilution via continuous score averaging.
2. **Honest Blind-Spot Preservation (`FNR = 0.0500`):** The 2 remaining covered misses (`selective_risk = 0.0385` = 2/52) correspond strictly to `stripped_blur_evasion`, where C2PA/Spatial/Watermark are wholly absent and passive detectors fail to trigger on uniform Gaussian blur — preserved honestly rather than hidden behind fake certainty.
