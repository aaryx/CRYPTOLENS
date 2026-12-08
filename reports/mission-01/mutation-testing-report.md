# CRYPTOLENS Mission 01 — Mutation Testing Report (`M01-T11`)

**Primary Skills Used:** `mutation-testing`, `verification-before-completion`

## 1. Tooling Disclosure

Neither `mewt`/`muton` nor `mutmut` is installed in the local Windows Python `3.14.3` environment. Rather than misrepresenting coverage metrics as mutation testing, a deterministic source-level mutant harness (`run_mutation_check.py`) was executed inside an isolated temporary workspace (`src/`, `schemas/`, `tests/`, `experiments/`, `datasets/` copied and tested with `PYTHONPATH` shadowed ahead of `.venv`) across `20` targeted semantic/security mutants in `src/cryptolens_ref/`.

## 2. Mutant Results Summary

- **Total Mutants Tested:** `20`
- **Mutants Killed:** `20`
- **Mutants Survived:** `0`
- **Kill Rate:** `100.0%` (`20 / 20`, observed in `m01_t11_security_mutation.json`)

| Mutant ID | File | Targeted Mutation | Outcome |
|---|---|---|---|
| `MUT-01` | `claims.py` | Disable `VerificationStatus.INVALID` branch (`if False:`) | KILLED |
| `MUT-02` | `claims.py` | Corrupt `ABSENT` to return `INVALID_BINDING` (`Rule 7` violation) | KILLED |
| `MUT-03` | `trust.py` | Promote `REVOKED` signer to `TRUSTED_REVOCATION_CHECKED` | KILLED |
| `MUT-04` | `trust.py` | Promote `UNTRUSTED`/`UNKNOWN` to `TRUSTED_OFFLINE_UNCHECKED` | KILLED |
| `MUT-05` | `trust.py` | Disable missing `revocation_checked` downgrade in `offline_strict` | KILLED |
| `MUT-06` | `policy.py` | Disable `forbid_scalar_averaging` guard (`Rule 16`) | KILLED |
| `MUT-07` | `policy.py` | Relax `file_bytes <= 0` to `file_bytes < 0` | KILLED |
| `MUT-08` | `policy.py` | Replace `width * height` overflow check with `width + height` | KILLED |
| `MUT-09` | `evidence.py` | Disable `offline_strict` egress ban | KILLED |
| `MUT-10` | `evidence.py` | Drop `math.isfinite(f)` check on unit floats (`NaN`/`Inf` slip) | KILLED |
| `MUT-11` | `evidence.py` | Allow deterministic classes to carry `is_probabilistic=True` | KILLED |
| `MUT-12` | `evidence.py` | Allow `ROOT_ONLY` spatial proofs to carry `tile_coords` | KILLED |
| `MUT-13` | `reconciliation.py` | Remove `evidence_id` sorting (break permutation invariance `INV-08`) | KILLED |
| `MUT-14` | `reconciliation.py` | Disable duplicate `evidence_id` rejection (`INV-10`) | KILLED |
| `MUT-15` | `reconciliation.py` | Disable mismatched `asset_id` rejection (`INV-10`) | KILLED |
| `MUT-16` | `reconciliation.py` | Disable `_eval_spatial` `invalid` branch | KILLED |
| `MUT-17` | `reconciliation.py` | Force `fpr_ok = True` (bypass `watermark_max_fpr` bound) | KILLED |
| `MUT-18` | `reconciliation.py` | Invert `score >= thresh` to `score < thresh` | KILLED |
| `MUT-19` | `reconciliation.py` | Disable `offline_strict` rejection of `network_egress_allowed=True` | KILLED |
| `MUT-20` | `serialization.py` | Change `allow_nan=False` to `allow_nan=True` in `canonical_json` | KILLED |

## 3. Limitations

- Targeted 20 semantic/security mutants rather than exhaustive operator mutation over all AST nodes (`mewt` / `muton` / `cargo-mutants` unavailable in Mission 01). When Rust crates (`M02`) are introduced, full `cargo-mutants` coverage should complement these targeted checks.
