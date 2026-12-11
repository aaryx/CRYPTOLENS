# Systematic Seven-Condition Ablation Study Report (`M06-T14`)

**Status:** `[VERIFIED]` — All seven controlled ablations executed deterministically on [`experiments/hybrid-fusion/adversarial_casebook_m06.json`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/adversarial_casebook_m06.json) (`n = 66`, `k = 63` independent source clusters).

---

## 1. Ablation Results Table

| Configuration | MVR (95% Cluster CI) $\downarrow$ | Coverage $\uparrow$ | Selective Risk (95% CI) $\downarrow$ | Abstain Rate | Conflict Det. (95% CI) $\uparrow$ | FPR $\downarrow$ | FNR $\downarrow$ | Primary Degraded Regime When Removed |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **Full `cryptolens_v2_nexus_abstain`** | **`0.0000`** `[0.00, 0.00]` | `0.7879` | **`0.0385`** `[0.000, 0.100]` | `0.2121` | **`1.0000`** `[1.00, 1.00]` | **`0.0000`** | **`0.0500`** | Baseline full hybrid architecture |
| **1. `ablation_without_c2pa`** | `0.2121` `[0.123, 0.328]` | `0.7121` | `0.4468` `[0.311, 0.587]` | `0.2879` | `0.3214` `[0.143, 0.500]` | `0.5455` | `0.3750` | Blind to broken hard bindings, untrusted/revoked certs, and CF-01/CF-03 provenance clashes; FPR spikes to 54.6% |
| **2. `ablation_without_spatial`** | `0.1667` `[0.079, 0.257]` | `0.7576` | `0.2200` `[0.115, 0.340]` | `0.2424` | `0.8929` `[0.778, 1.000]` | `0.0000` | `0.0500` | Vulnerable to watermark transplantation (`S10`), spatial replay (`S15`), and root-only violations (`S16`) |
| **3. `ablation_without_watermark`** | `0.1061` `[0.044, 0.182]` | `0.8182` | `0.1667` `[0.076, 0.269]` | `0.1818` | `0.7500` `[0.588, 0.897]` | `0.0000` | `0.2250` | Misses CF-01 AI-watermark clashes (`S03`), CF-07 soft-binding mismatches (`S08b`), and CF-09 (`S11`) |
| **4. `ablation_without_passive`** | `0.0303` `[0.000, 0.076]` | `0.7576` | `0.0400` `[0.000, 0.100]` | `0.2424` | `0.4286` `[0.250, 0.615]` | `0.0000` | `0.0500` | Fails when C2PA/Spatial/WM are stripped cleanly (`stripped_high_passive` falls back to abstention) |
| **5. `ablation_without_dependency_graph`** | `0.0000` `[0.00, 0.00]` | `0.8333` | `0.0364` `[0.000, 0.094]` | `0.1667` | `0.8929` `[0.760, 1.000]` | `0.0000` | `0.0500` | Misses `OP-01` cycle anomalies (cycles go undetected) and inflates `independent_support_count` on `S17` derived duplicates (`1 -> 3` votes) |
| **6. `ablation_without_abstention`** | `0.0000` `[0.00, 0.00]` | `1.0000` | `0.0606` `[0.015, 0.121]` | `0.0000` | `1.0000` `[1.00, 1.00]` | `0.0000` | `0.1000` | Forces predictions on ambiguous watermark collisions (`S12`) and OOD passive inputs (`S19`), nearly doubling selective risk & FNR |
| **7. `ablation_without_conflict_aware`** | `0.2121` `[0.119, 0.313]` | `1.0000` | `0.2879` `[0.185, 0.391]` | `0.0000` | `0.0000` `[0.00, 0.00]` | `0.1304` | `0.3250` | Reverts to naive hierarchical prioritization; completely blind to CF-01..CF-09 and elevates FPR (`13.0%`) and FNR (`32.5%`) |

---

## 2. Diagnostic Summary

Every single architectural pillar in Mission 06 produces a measurable, non-redundant protective effect:
- Removing **C2PA** or **Conflict Awareness** pushes `MVR` above **`0.21`**.
- Removing **Spatial Integrity** allows watermark transplantation to cause **`0.1667` MVR**.
- Removing **Watermarking** removes soft-binding recovery and leaves **`0.1061` MVR** against AI provenance clashes.
- Removing **Dependency Graph** drops `conflict_detection_rate` from **`1.0000 -> 0.8929`** (blind to `OP-01` cycles) and permits duplicate corroboration inflation.
- Removing **Asymmetric Abstention** increases `FNR` from **`0.0500 -> 0.1000`** (`selective_risk 0.0385 -> 0.0606`).
