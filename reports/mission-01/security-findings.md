# CRYPTOLENS Mission 01 — Security Findings & Sharp-Edges Review (`M01-T11`)

**Scope:** `src/cryptolens_ref/`, `experiments/`, `datasets/`, installed toolchains  
**Primary Skills Used:** `sharp-edges`, `differential-review`, `cryptolens-media-parser-security`, `systematic-debugging`

## 1. Static Analysis Tool Availability & Scope Disclosure

| Check / Tool | Status | Observed Scope & Output |
|---|---|---|
| Python AST dangerous-call & shell-injection scan (`src/`, `experiments/`, `datasets/`) | **Executed [VERIFIED]** | `0` dangerous calls (`eval`, `exec`, `compile`, `__import__`, `pickle.loads`, `yaml.load`, `os.system`, `subprocess.run(shell=True)`). |
| Hypothesis PBT & sharp-edge unit suite | **Executed [VERIFIED]** | `100 / 100` passing; caught and resolved `_eval_spatial` precedence bug (`INV-03`). |
| `semgrep` / `bandit` / `cargo-fuzz` | **Unavailable locally (`BLOCKED`)** | Not installed in `.venv` or Windows MSVC (`cargo-fuzz` requires Linux/WSL). Recorded honestly; NOT claimed as passed. |
| `cargo-audit` / `cargo-deny` | **Installed in `M01-T02` [VERIFIED]** | Verified binaries in `%USERPROFILE%\.cargo\bin`; Mission 01 contains no committed Rust workspace crate yet (`Cargo.toml` creation begins in Mission 02). |

## 2. Findings Log

### [SF-01] Fixed — Secondary `UNAVAILABLE` Spatial Proof Could Mask Proven `INVALID` Tampering
- **Severity:** High (`INV-03` policy bypass risk)
- **Location:** `src/cryptolens_ref/reconciliation.py` (`_eval_spatial`)
- **Root Cause:** Presence of any `SPATIAL_INTEGRITY_PROOF` in `FAILED` or `UNAVAILABLE` returned `"PROOF_MISSING_OR_MALFORMED"` prior to checking whether another spatial proof returned `INVALID`.
- **Remediation:** Moved `invalid` check before `FAILED`/`UNAVAILABLE`; verified by Hypothesis (120 examples) and explicit regression test. **Status: RESOLVED.**

### [SF-02] Fixed — Boolean Spoofing (`True`/`False`) Accepted as Integer Media Bounds
- **Severity:** Low (Sharp-Edge API misuse)
- **Location:** `src/cryptolens_ref/policy.py` (`validate_media_bounds`)
- **Root Cause:** In Python `isinstance(True, int)` is `True`; passing `True` could bypass `> 0` / dimension arithmetic silently.
- **Remediation:** Explicit `isinstance(v, bool) or not isinstance(v, int)` guard raising `TypeError`. Verified by `test_adv_validate_media_bounds_rejects_booleans_and_non_ints`. **Status: RESOLVED.**

### [SF-03] Fixed — `offline_strict` Policy Needed Explicit Record-Level Egress Guard
- **Severity:** Medium (Privacy / Execution Boundary)
- **Location:** `src/cryptolens_ref/reconciliation.py` (`reconcile`)
- **Root Cause:** Individual `ExecutionEnvironment` allowed `online_authorized` (`network_egress_allowed=True`), which could enter `reconcile(..., PolicyConfig(mode="offline_strict"))`.
- **Remediation:** Added explicit fail-closed check rejecting records with `network_egress_allowed=True` when `policy.mode == "offline_strict"`. **Status: RESOLVED.**

### [SF-04] Known Design Limit — Native Parser Fuzzing Deferred to Linux/WSL2 in Mission 02
- **Severity:** Informational (Platform Boundary)
- **Explanation:** Bounded PNG IHDR header guards and `validate_media_bounds` protect the Python reference boundary, but untrusted C/Rust container parsing (`JPEG`/`BMFF`) requires native/WASM Rust fuzz harnesses (`cargo-fuzz` + ASan) in a Linux/WSL2 runner provisioned in Mission 02.
