# Mission 08 Adversarial & Security Validation Report (`M08-T16`, `M08-T22`)

**Date:** 2026-12-13  
**Mutation Evidence:** [`reports/mission-08/runtime-mutation-results.json`](./runtime-mutation-results.json)  
**TypeScript Security Harness:** [`web/scripts/run_ts_security_tests.mjs`](../../web/scripts/run_ts_security_tests.mjs)  
**Browser Adversarial Verification:** [`experiments/mission-08/results/browser_wasm_webgpu_results.json`](../../experiments/mission-08/results/browser_wasm_webgpu_results.json)

---

## 1. Adversarial Browser & Worker Stress Cases Verified

1. **Malformed / Truncated Media Container + XSS Filename Injection**:
   - Chromium submitted truncated PNG bytes (`IEND` stripped) with crafted filename payload (`<script>alert(1)</script>.png`) through `CryptolensWorkerClient`.
   - Observed result across all `3` Chrome modes: cleanly rejected (`rejected: true`) with structured error `WORKER_EXECUTION_ERROR: INGESTION_ERROR: malformed or truncated media container (FAILED_TRUNCATED_CONTAINER): PNG missing IEND terminator chunk`, zero unhandled page exceptions, `xssTriggered: false` (`main.ts` uses safe `textContent` DOM rendering rather than `innerHTML`).
2. **Tampered ONNX Model Binary Hash (`MODEL_HASH_MISMATCH`)**:
   - Validated in Chrome `headless_coop_coep_isolated` and `chrome_vulkan_webgpu_probe` (`tamperCheck`): flipping a single byte in `decoder_Q.onnx` tripped WebCrypto digest verification immediately (`expected=sha256:ee3268f057c9...` vs `actual=sha256:a24dc6ceb19f...`), preventing ONNX Runtime session creation.
3. **Simulated WebGPU Failure / Device Loss Fallback**:
   - Enabling `forceSimulateDeviceLoss` cleanly logged `outcome: "runtime_failure"`, preserved `fallback_from: "webgpu"`, switched execution to `actual_provider: "wasm"`, and never reported hardware acceleration.
4. **Pre-Dispatch Cancellation (`AbortController`) & Resource Limit Checks (`M08-T06`, `M08-T16`)**:
   - `run_ts_security_tests.mjs` (`checks: 4`) verified zero-post pre-aborted client calls (`postedCount == 0`), D3D12 Microsoft WARP spoofing rejection (`is_software_renderer == true`, `hardware_accelerated_verified == false`), and missing-evidence non-concealment.
   - Browser `cancelTest` verified in-flight job abort (`cancelledCorrectly: true`).

---

## 2. Targeted Security Mutation Testing Campaign (`M08-T22`)

Executed via `scripts/run_m08_mutation_campaign.py` cleanly in temporary file restore blocks across Python (`pytest`), Rust (`cargo test`), and TypeScript (`node scripts/run_ts_security_tests.mjs`):

- **Summary:** `14` defined / `14` executed / **`14` KILLED (`100.0%`)** / `0` survived / `0` invalid.

| Mutant ID | Category | Ecosystem | Target File | Fault Injected | Status |
|---|---|---|---|---|---|
| `M08-MUT-01` | `bypass_model_hash` | Python | `src/cryptolens_ref/forensics/backend.py` | Bypass SHA-256 check in `OfflineForensicOnnxBackend` | **KILLED** |
| `M08-MUT-02` | `bypass_model_license` | Python | `src/cryptolens_ref/forensics/backend.py` | Bypass `RESEARCH_ONLY_LICENSE_BLOCKED` check | **KILLED** |
| `M08-MUT-03` | `bypass_model_hash` | TypeScript | `web/src/model_registry.ts` | Bypass WebCrypto SHA-256 model digest gate | **KILLED** |
| `M08-MUT-04` | `misreport_ep` | Rust | `crates/cryptolens-types/src/runtime.rs` | Allow software renderer to claim `hardware_accelerated_verified = true` | **KILLED** |
| `M08-MUT-05` | `misreport_ep` | Python | `src/cryptolens_ref/runtime/capabilities.py` | Allow WebGPU availability without execution to claim HW accel | **KILLED** |
| `M08-MUT-06` | `misreport_ep` | TypeScript | `web/src/capabilities.ts` | Treat Microsoft WARP D3D12 software adapter as HW GPU | **KILLED** |
| `M08-MUT-07` | `weaken_resource_limits` | Python | `src/cryptolens_ref/runtime/scheduler.py` | Disable decoded pixel cap enforcement | **KILLED** |
| `M08-MUT-08` | `weaken_resource_limits` | Rust | `crates/cryptolens-policy/src/scheduler.rs` | Disable bounded queue depth enforcement | **KILLED** |
| `M08-MUT-09` | `disable_cancellation` | Python | `src/cryptolens_ref/runtime/scheduler.py` | Ignore caller cancellation flag | **KILLED** |
| `M08-MUT-10` | `disable_cancellation` | TypeScript | `web/src/protocol.ts` | Ignore `AbortSignal` pre-dispatch abort in worker client | **KILLED** |
| `M08-MUT-11` | `conceal_missing_evidence` | Python | `src/cryptolens_ref/runtime/scheduler.py` | Set `implies_authenticity = True` for skipped stages | **KILLED** |
| `M08-MUT-12` | `conceal_missing_evidence` | Rust | `crates/cryptolens-policy/src/scheduler.rs` | Omit missing evidence reason on skipped watermark stage | **KILLED** |
| `M08-MUT-13` | `weaken_privacy` | Rust | `crates/cryptolens-provenance/src/c2pa_adapter.rs` | Allow network options under `offline_strict` | **KILLED** |
| `M08-MUT-14` | `weaken_privacy` | Python | `src/cryptolens_ref/policy.py` | Allow arbitrary online network mode in `PolicyConfig` | **KILLED** |

**Note on Regression Hardening:** Earlier in Mission 08, targeted mutations `M08-MUT-04`, `M08-MUT-06`, and `M08-MUT-10` temporarily survived due to insufficient unit assertions on `is_software_renderer` precedence, Microsoft D3D12 WARP description patterns, and pre-aborted worker post counts; dedicated tests were added to Rust (`runtime.rs`) and TS (`run_ts_security_tests.mjs`), driving kill rate cleanly to `14/14`.
