# CRYPTOLENS — Mission 08 (`FORGEMESH`) Execution Plan

**Mission Code:** `Mission 08: FORGEMESH`  
**Theme:** High-Performance Local Inference, WebAssembly, WebGPU and Runtime Assurance  
**Baseline Commit:** [`55b0f50063b66150a209b35ce2824911f832141b`](https://github.com/aaryx/CRYPTOLENS/commit/55b0f50063b66150a209b35ce2824911f832141b) (`HEAD == origin/main`)  
**Planning Governance:** [`gravitas`](file:///d:/Project/CRYPTOLENS/.agents/skills/gravitas/SKILL.md), [`writing-plans`](file:///d:/Project/CRYPTOLENS/.agents/skills/writing-plans/SKILL.md), [`executing-plans`](file:///d:/Project/CRYPTOLENS/.agents/skills/executing-plans/SKILL.md)

---

## 1. Policy Decision Record

```json
{
  "planning": "deep",
  "context_depth": "workspace",
  "verification_depth": "comprehensive",
  "delegation": "selective",
  "reason_codes": [
    "multi-crate-rust-and-wasm",
    "browser-security-and-csp",
    "hardware-webgpu-validation",
    "model-optimization-without-m07-leakage"
  ]
}
```

---

## 2. Phase & Work Package Map (`M08-T01`–`M08-T26`)

| Phase | Tasks | Scope & Engineering Boundary | Primary Verification Gates |
|---|---|---|---|
| **A. M07 Closure & CI Remediation** | `M08-T01`–`M08-T04` | Baseline verification (`572` Py + `216` Rust tests); root-cause fix for Ubuntu `49080165407` CRLF/LF hash failure; unsuppressed RustSec triage (`49080165460`); M07 scientific protocol/hash preservation | `pytest`, `cargo test/fmt/clippy/deny/audit`, LF/CRLF regression tests |
| **B. Hardware-Aware Runtime** | `M08-T05`–`M08-T06` | Typed runtime capability descriptor (`Native CPU`, `WASM CPU`, `WASM SIMD`, `WebGPU`, optional native GPU) & resource-bounded scheduler (`FAST`, `BALANCED`, `DEEP RESEARCH`) | JSON schema validation, parity tests, scheduler limit & skip non-authenticity tests |
| **C. Production WASM Core** | `M08-T07`–`M08-T09` | Extend WASM module (`C2PA`, trust profiles/epoch, spatial Merkle, metadata bounds, `reconcile_v2`); size/LTO/`wasm-opt` benchmarks; Worker-isolated protocol (`AbortController`, bounded queues, COOP/COEP + single-thread fallback) | Native-vs-WASM parity tests, Playwright browser execution, binary size measurements |
| **D. Real WebGPU Validation** | `M08-T10`–`M08-T12` | Local pinned `onnxruntime-web` (zero CDN), SHA-256 verification, real Chrome execution on RTX 3050 Laptop GPU distinguishing hardware adapter vs SwiftShader (`BLOCKED` if HW fails), pre/post GPU optimization checks | Live browser WebGPU / CPU fallback harnesses + device-loss recovery tests |
| **E. Model & Memory Optimization** | `M08-T13`–`M08-T15` | Profile `TrustMark Q`, `SAFIRE`, and research-only `TruFor`; evaluate graph optimization/FP16/INT8/sliding-window tiling on disjoint M08 dev corpus under predeclared tolerances & OS RSS bounds (`8 GB RAM / 4 GB VRAM`) | Accuracy/IoU/BER parity checks, OS `GetProcessMemoryInfo` / RSS measurement |
| **F. Security & Offline Privacy** | `M08-T16`–`M08-T17` | Restrictive CSP (`script-src 'self'; object-src 'none'`, no `unsafe-eval`), untrusted input fuzz/edge tests, zero external network verification under Playwright request interception | Security & offline network-silence Playwright + pytest checks |
| **G. Performance Science** | `M08-T18`–`M08-T20` | Build source-disjoint M08 development corpus (zero SHA-256/pHash overlap with M07); run paired repeated Native/WASM/GPU stage benchmarks; compute effect sizes, CIs, Pareto plots & honest negative findings | Disjointness invariant tests, reproducible benchmark scripts & raw JSON logs |
| **H. Browser Lab, Tests & CI** | `M08-T21`–`M08-T23` | Minimal local browser verification lab (`web/`), runtime security mutation campaign (`M08-T22`), and extended `.github/workflows/ci.yml` (WASM/TS/Playwright cleanly separated from HW GPU gate) | Playwright E2E, targeted mutation kill report, cross-OS GitHub Actions |
| **I–J. Docs & Publication** | `M08-T24`–`M08-T26` | Update `README.md` (`+7` Mermaid diagrams), `CHANGELOG.md`, ADRs, 23 files in `reports/mission-08/`, peer review, risk register, logical commits, push as `aaryx`, verify remote workflows | Remote SHA parity, CI/Security/Reproducibility workflow observations |

---

## 3. Non-Negotiable Constraints Carried Forward

1. **Zero Mission 07 Leakage:** No `data/raw/m07_*` or `datasets/mission-07/` cluster is used to tune thresholds, quantization, or tile parameters.
2. **Honest Hardware & Advisory Reporting:** Software WebGPU (`SwiftShader`) is never labeled hardware acceleration; unresolved `RUSTSEC` advisories (`2023-0071`, `2026-0543`, `2024-0370`) remain unsuppressed in `deny.toml` and `security.yml`.
3. **Strict Skill Ledger Integrity:** Every skill row in `skill-execution-matrix.md` maps strictly to `SKILL.md` files read in session and commands observed directly.
