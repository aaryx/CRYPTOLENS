# Security, Privacy, Fuzzing & Supply-Chain Audit (`M06-T16`)

**Status:** `[VERIFIED]` — Audited on compiled Rust crates, Python reference engine, Git tree, ONNX locks, and 32 targeted security mutants.

---

## 1. Zero-Trust Supply-Chain & Advisory Audit

### Rust Ecosystem (`cargo audit` + `cargo deny check`)
- **Scanned:** `351` crate dependencies (`Cargo.lock`), `1,641` RustSec advisories fetched fresh on `2026-12-11`.
- **`cargo deny check licenses bans sources`:** **`PASS`** (`bans ok, licenses ok, sources ok`; wildcard-version check passes; duplicate `thiserror` `1.0`/`2.0` noted as non-blocking transitive `iref`/`c2pa` dependency warning).
- **`cargo audit` Disclosed Unsuppressed Items (Explicit Policy — Never Suppressed):**
  1. **`RUSTSEC-2023-0071`** (`rsa 0.9.10`, Medium `5.9`, Marvin timing side-channel via transitive `c2pa 0.92.5`): **Mitigated operationally** — CRYPTOLENS research signing/verification enforce ECDSA ES256 (`p256`); RSA decryption primitives are not invoked. Kept unsuppressed in [`deny.toml`](file:///d:/Project/CRYPTOLENS/deny.toml) and `.github/workflows/security.yml`.
  2. **`RUSTSEC-2026-0543`** (`chrono 0.4.45`, Unmaintained warning): No patched compatible release available upstream; bounded timestamp strings parsed strictly without calendar exploit paths.
  3. **`RUSTSEC-2024-0370`** (`proc-macro-error 1.0.4`, Unmaintained compile-time macro warning): Compile-time only, zero runtime attack surface.

### Python / Model / Git Publication Boundary Scan
- **Tracked & Working-Tree Audit:** Scanned `1,331` candidate files (`git ls-files --others --exclude-standard -c`) — `0` files $> 10\text{ MB}$, `0` tracked `.onnx`/`.safetensors`/`.pt`/`.key` model or key binaries, `0` leaked API tokens or personal credentials (the sole `PRIVATE KEY` pattern hit resides intentionally inside synthetic test fixture `crates/cryptolens-fixtures/tests/signing_sidecar_wasm_parity_tests.rs`).
- **Offline Model SHA-256 Lock Verification:**
  - `trustmark-q-encoder` (`17,312,208 B`, MIT), `trustmark-q-decoder` (`47,401,222 B`, MIT) verified `[OK]`.
  - `trufor-research-v1` (`275,707,211 B`, research-only gated via `allow_research_models=False`), `safire-encoder-v1` (`372,244,497 B`, Apache-2.0/CC-BY-4.0), `safire-decoder-v1` (`16,483,491 B`) verified `[OK]`.

---

## 2. Adversarial Security & Fuzz Boundaries Hardened in Mission 06

| Boundary / Attack Surface | Defense Mechanism Verified | Test / Verification Evidence |
|---|---|---|
| **Corroboration DAG Exhaustion & Stack Overflow (`CWE-400` / `CWE-674`)** | Hard limits enforced upfront in Python & Rust: `MAX_GRAPH_NODES = 256`, `MAX_GRAPH_EDGES = 512`, `MAX_TRAVERSAL_DEPTH = 32` | `test_dependency_graph_rejects_node_and_edge_exhaustion`, Rust `v2_enforces_graph_node_bounds_and_rejects_excess` |
| **Cycle Bomb / Dangling Reference / Self-Loop Spoofing** | Deterministic 3-color cycle DFS + `non_list_dependency_ids` + self-loop + missing-ID detection emitting `OP-01_CYCLIC_OR_MISSING_DEPENDENCY` & `ABSTAIN` (unless overridden by established hard violation) | `test_dependency_graph_rejects_self_loop_and_non_list_attrs_and_missing_parent`, Rust `v2_cycle_and_missing_dep...` |
| **Duplicate / Derived Assertion Inflation** | Explicit collapse via `dependency_ids` ancestor propagation, `shared_manifest_id`, `shared_anchor_id`, and `model_family` | Verified identical `independent_support_count == 1` across Python & Rust (`test_m06_v2_fusion_parity.py`) |
| **NaN / Inf / Uncalibrated Score Bypass** | Finite `[0.0, 1.0]` check in `CalibrationInfo`; uncalibrated passive predictions forced to `ABSTAINED`; empirical watermark FPR $> \text{max\_fpr}$ blocked from `SUPPORTS` | `test_calibration_rejects_nan_inf_and_non_unit_scores`, `test_wm_fpr_gate_and_uncalibrated_passive_abstention` |
| **Trust Bypass / Historical Masking / Abstain Hiding Violations** | `TP-01` blocks revoked/expired/untrusted C2PA math from `VERIFIED_PROVENANCE`; `576`-state exhaustive & Hypothesis checks verify `P(ABSTAIN \| established_violation) = 0` | `test_m06_formal_invariants.py`, `test_violations_preserve_revoked_spatial_and_cf01_against_ood_abstention` |
| **Network Egress & License Isolation (`Privacy / Rule 11`)** | `analyze_media_four_signal` strictly rejects `mode != "offline_strict"`, enforces `allow_research_models=False` default on TruFor, and passes `socket` monkeypatch canary | `test_orchestrator_zero_network_egress_canary`, `test_orchestrator_trufor_research_gate_enforced` |
| **Structured JSON Fuzzing (`libFuzzer`)** | Expanded [`fuzz/fuzz_targets/fuzz_reconcile.rs`](file:///d:/Project/CRYPTOLENS/fuzz/fuzz_targets/fuzz_reconcile.rs) to fuzz both `reconcile` & `reconcile_v2` on arbitrary bytes (`GitHub Actions fuzz.yml` verified Linux build/execution) | `.github/workflows/fuzz.yml` |

---

## 3. Security Mutation Testing Results (`M06-PY-01` .. `M06-PY-32`)

Executed in isolation via [`scripts/run_m06_mutation_campaign.py`](file:///d:/Project/CRYPTOLENS/scripts/run_m06_mutation_campaign.py) across [`dependency_graph.py`](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/dependency_graph.py) (`11` mutants) and [`fusion_v2.py`](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/fusion_v2.py) (`21` mutants), logging [`reports/mission-06/nexus-mutation-results.json`](file:///d:/Project/CRYPTOLENS/reports/mission-06/nexus-mutation-results.json):

- **Total Targeted Non-Equivalent Mutants:** `32`
- **Killed:** **`32 / 32` (`100.0%`)**
- **Survived:** **`0`**
- **Remediation Insight During Campaign:** Initial mutation runs identified missing direct branch assertions on `REVOKED_SIGNER`/`SPATIAL`/`CF-01` preservation under OOD coexistence (`M06-PY-16, 20, 21, 22`) and `CROSS_SIGNAL_DISCREPANCY` escalation (`M06-PY-30`), as well as an initially redundant check (`M06-PY-26`). Adding dedicated behavioral tests closed every reachable security mutation gap cleanly.
