# CRYPTOLENS Mission 02 — Independent Mission 01 Baseline Audit (`M02-T01`)

**Skills Applied:** `audit-context-building`, `differential-review`, `verification-before-completion`, `cryptolens-research-integrity`  
**Audit Date:** 2026-12-08T22:02+05:30

## 1. Independent Verification of Reported Baseline

| Metric / Claim | Reported M01 Baseline | Independently Reproduced Value | Status |
|---|---|---|---|
| Installed skills (`scripts/validate_skills.py`) | `71/71` PASS, `1` warning | `71/71` PASS, `0` FAIL, `1` warning (`writing-skills/SKILL.md`) | **VERIFIED** |
| Routing tests (`scripts/test_skill_activation.py`) | `12/12` PASS | `12/12` PASS (`all_passed: true`) | **VERIFIED** |
| Gravitas diagnostics (`doctor.py`) | Core detected | `gravitas_core_detected: true` (`SHA-256 88a85ae...`) | **VERIFIED** |
| Python tests + statement coverage | `100` passing, `442/442` (`100%`) | `100 passed in 1.93s`, `442/442` stmts (`100%`) | **VERIFIED** |
| Branch coverage (`pytest --cov-branch`) | *Not measured in M01* | **`214/216` branches (`99%`) — 2 partial gaps** | **AUDIT FINDING** |
| Research bibliography (`references.bib` / `paper-matrix.csv`) | `55` entries | `55` BibTeX keys / `55` CSV rows | **VERIFIED** |
| Feasibility / pilot counts | `13` C2PA, `48` assets, `18` masks, `6` sources | `13` C2PA, `48` assets, `18` masks, `6` sources | **VERIFIED** |
| Central skills (`D:\Project\Skills`) | `31` untouched | `31` directories | **VERIFIED** |
| Git commits | `85c98f8`, `5a64e3d`, `1ac5500`, `292fde6` | Present on `main`; minor `skills.lock.json` timestamp churn on `validate_skills.py` run | **VERIFIED** |

## 2. Deep Audit Findings

### [BA-01] Branch Coverage Concealed `reconciliation.py` Edge Cases (`214/216`, `99%`)
- `442/442` (`100%`) statement coverage hid two untested branch paths in `src/cryptolens_ref/reconciliation.py`:
  1. `43->45` (`_eval_watermark`): When `WATERMARK_OUTPUT` has `verification_status == VALID` and `calibration is None` or `empirical_fpr is None`, `fpr_ok` defaults to `True`. Uncalibrated watermark outputs should either fail a closed policy gate or have explicit branch tests documenting why uncalibrated detection defaults.
  2. `226->229` (`if "INSUFFICIENT_EVIDENCE" not in labels:`): Dead false branch because `"INSUFFICIENT_EVIDENCE"` is never inserted prior to line `226`.

### [BA-02] Python Network Instrumentation Scope Boundary (`tests/test_privacy_offline.py`)
- Monkeypatching Python's `socket.socket`, `urllib.request.urlopen`, `requests.Session.request`, and `http.client` protects pure-Python egress paths.
- However, `c2pa-python 0.39.1` wraps compiled native Rust binaries (`c2pa_c` / `reqwest` / Windows TLS stacks), which execute OS syscalls outside Python's `socket` module. Claims of zero native outbound egress require **native OS-level loopback/process instrumentation** (`M02-T10`).

### [BA-03] Spatial Error-Precedence Defect Independently Reproduced
- Injecting the M01 defect (`FAILED`/`UNAVAILABLE` checked before `INVALID` inside `_eval_spatial`) into an isolated temporary workspace and running `test_pbt_and_coverage.py` failed cleanly (`exit=1`, `"PROOF_MISSING_OR_MALFORMED"` returned instead of `"SPATIAL_VIOLATION_LOCALIZED"`). Regression detection confirmed.

### [BA-04] Mutation Harness Assessment
- The 20 targeted mutants cover critical security and domain invariants (claim validation, trust revocation, scalar averaging, `NaN` guards, `ROOT_ONLY` proof rules, permutation sorting) with zero trivial/equivalent mutants, while remaining a curated targeted set rather than exhaustive AST operator mutation.
