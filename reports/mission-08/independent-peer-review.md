# Mission 08 Independent Skeptical Peer Review (`M08-T25`)

**Reviewer Persona:** Independent Systems, Cryptography & Applied ML Methodologist  
**Target:** CRYPTOLENS — Mission 08 (`FORGEMESH`) Deliverables & Evidence Chain  
**Verdict:** **CONDITIONAL ACCEPT — Scientifically Honest; Hardware WebGPU Unverified as Disclosed**

---

## 1. Independent Assessment by Evidence Axis

### A. Mission 07 Data Separation & Methodological Hygiene
- **Verified:** Mission 07 frozen protocol (`c1af751d5cc2d4705aa6f5c9ecc0740fe3b83ae65d2d3d29bb0839ba2190b20e`) and `sealed_predictions_v1.jsonl` remain untouched; Mission 08 optimization experiments run solely on a strictly disjoint 12-cluster (57-item) development corpus (`min_phash_hamming_vs_m07 = 16`, `sha256_overlap_count = 0`, `title_overlap_count = 0`) validated automatically by `tests/test_m08_dev_corpus_disjoint.py`.
- **Minor Observation:** Mission 08 did *not* trigger a confirmatory Mission 07 re-run on `1,140` images, which properly preserves Mission 07 preregistration boundaries. Any future claim comparing tuned vs untuned accuracy on confirmatory data will require a fresh Mission 09 preregistration lock.

### B. WebGPU Honest Classification (`M08-T11`, `M08-T12`)
- **Verified Strength:** Rather than accepting Chrome's D3D12 `Microsoft Basic Render Driver` / `WARP` (`adapter_architecture: "warp"`, empty description) or silently falling back and claiming GPU support, the team added explicit WARP detection (`web/src/capabilities.ts`, `crates/cryptolens-types/src/runtime.rs`, `src/cryptolens_ref/runtime/capabilities.py`), verified anti-spoofing with `M08-MUT-04`/`05`/`06` mutations, and marked hardware RTX 3050 WebGPU execution `BLOCKED / NOT_VERIFIED`.
- **Gap Remaining:** Hardware WebGPU kernel latency and shader precision (`fp16`/`fp32` parity vs CPU ORT) on RTX 3050 remain untested because host Chrome 158 refused a non-WARP hardware Dawn adapter even under Vulkan/D3D11 overrides.

### C. Model Optimization & Quantization Rigor (`M08-T13`, `M08-T14`)
- **Rejected Candidates Documented Honestly (`Rule 13`):**
  - `TrustMark decoder_Q_ort_opt.onnx` nearly doubled disk size (`45.21 MB -> 90.38 MB`) and degraded CPU latency (`30.74 ms -> 37.84 ms`); rejected cleanly.
  - `TrustMark decoder_Q_int8_dyn.onnx` failed ORT graph type validation (`INVALID_GRAPH` on `tensor(float16)`); rejected cleanly without bypassing validation.
- **Accepted Research Quantization Caveat:** `trufor_research_v1_int8_dyn.onnx` (`119.34 MB`, `-54.6%`) passes predeclared tolerances (`image_score_mae = 0.00584`, `pixel_map_mae = 0.00228`), **however** `trufor` remains `[RESEARCH-ONLY]` license-restricted, and even with tuned CPU threads (`4T`) inference takes `5.37s–6.25s` on a medium image (`~100s` tiled at `2048x1536`). No deceptive "real-time browser AI forensics" claim is made.

### D. Native OS Memory vs Python Heap (`M08-T15`)
- **Verified Strength:** Using `Win32 GetProcessMemoryInfo` in isolated subprocesses caught ORT C++ arena allocations that Python `tracemalloc` missed (`220 MB` vs `3,888 MB` on SAFIRE; `16.7 MB` vs `958 MB` on TruFor). Disabling the arena + mem_pattern cut TruFor Peak Working Set `-26.65%` (`958 -> 703 MB`) and steady working set `-58.7%` (`945 -> 390 MB`), cut SAFIRE steady working set `-86.87%` (`3,785 -> 497 MB`) and Private Bytes `-78.05%` (`5,510 -> 1,210 MB`), and sequential unload cut multi-model steady WS `-90.67%` (`1,080 -> 101 MB`).
- **Remaining Weakness:** SAFIRE still spikes transiently to `3.70 GB` Working Set (`4.38 GB` commit) during ViT encoder forward execution, keeping it unsuitable for interactive `BALANCED` browser or 4 GB low-headroom environments.

### E. Supply Chain & Open Security Advisories (`M08-T03`)
- **Verified Transparency:** `RUSTSEC-2023-0071` (`rsa 0.9.10` Marvin Attack via transitive `c2pa_raw_crypto -> c2pa`), `RUSTSEC-2026-0543` (`chrono 0.4.45` unmaintained warning via `c2pa` / `rasn`), and `RUSTSEC-2024-0370` (`proc-macro-error 1.0.4` compile-time proc-macro warning) remain **unsuppressed** in `deny.toml` and `.github/workflows/security.yml`. Production cryptographic distribution remains blocked until upstream `c2pa-rs` / `c2pa_raw_crypto` resolves `RUSTSEC-2023-0071`.

---

## 2. Final Scientific Disposition

1. Do **not** upgrade Mission 08 beyond **research prototype** status (`Rule 19`).
2. Keep `SAFIRE` restricted to `DEEP_RESEARCH` native execution; keep `TruFor` explicitly opted-in `[RESEARCH-ONLY]`.
3. Retain hardware WebGPU in `[BLOCKED / NOT_VERIFIED]` status until tested on a host browser/driver combination that yields a real non-WARP hardware Dawn adapter.
