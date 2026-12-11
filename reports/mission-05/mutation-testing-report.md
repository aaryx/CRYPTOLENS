# CRYPTOLENS Mission 05: Targeted Security Mutation Testing Report (`M05-T17`)

**Campaign Harness:** [run_m05_mutation_campaign.py](file:///d:/Project/CRYPTOLENS/scripts/run_m05_mutation_campaign.py)  
**Machine-Readable Results:** [forensics-mutation-results.json](file:///d:/Project/CRYPTOLENS/reports/mission-05/forensics-mutation-results.json)  
**Skill Applied:** `mutation-testing`

---

## 1. Mutation Scope & Execution Methodology

Executed **`32` targeted security-critical mutants (`M05-PY-01` .. `M05-PY-32`)** across an isolated temporary copy of `src/` prepended via `pytest -o pythonpath=<tmp_src>` (overriding `pyproject.toml`'s editable `pythonpath` so test runs strictly execute the mutated source without mutating the working tree).

Mutant target surfaces:
- **Preprocessing & Coordinate Integrity (`M05-PY-01..08`)**: `max_encoded_bytes`, `max_pixels`, `max_width/height`, animated multi-frame rejection, EXIF orientations 6/8 inverse mapping, padding crop (`map_output_to_oriented`), RGBA alpha tracking.
- **Model Governance, `CWE-22` & Runtime Safety (`M05-PY-09..17`)**: Research-only license block, project-root containment, inside-root absolute path check, `.onnx.data` external data guard, `size_bytes`, SHA-256 verification, `NaN`/`Inf` rejection, min input side (`>= 32`), batch output shape guard.
- **Uncertainty, Reliability & Epistemic Separation (`M05-PY-18..25`)**: Low-reliability state gating, anomaly suppression inside low-reliability regions, abstention trigger, `ANALYSIS_FAILED` state preservation, bright green prohibition in `paint_state_overlay`, `VerificationStatus.FAILED` preservation, prohibition of `TRUSTED_VERIFIED` or `CRYPTOGRAPHIC_FACT` on passive outputs.
- **Split Hygiene & Reconciliation Precedence (`M05-PY-26..32`)**: `pilot_eval` split leakage guard, AUROC tie scoring, `CF-08` spatial intact vs passive tension, `CF-09` watermark mismatch vs clean passive conflict, localized passive anomaly elevation, `SPATIAL_INTEGRITY_VIOLATION > ABSTAIN` precedence, signed `c2pa.soft-binding` registry requirement.

---

## 2. Iterative Discovery & Test Remediation Outcome

- **Initial Campaign Pass:** **`27 / 32` killed (`84.4%`)**, surfacing `5` concrete test coverage gaps:
  1. `M05-PY-11`: No test supplied an *inside-root* absolute path (`relative_to` alone caught outside-root absolute paths).
  2. `M05-PY-17`: `loc_logits.shape[0] != 1` batch shape was untested independently of channel count (`_softmax_two_class` already caught channel count).
  3. `M05-PY-20`: Abstention tests lived in `test_m05_comprehensive_suite.py` outside the mutant's routed test targets.
  4. `M05-PY-21`: `test_forensic_runtime_security.py` checked overlay RGB values rather than directly asserting `failed.state_map == STATE_ANALYSIS_UNAVAILABLE` (letting zeroed `STATE_PASSIVE_WITHIN_BASELINE` slip past color threshold!).
  5. `M05-PY-27`: `test_forensic_calibration_tdd.py` lacked exact-tie AUROC inputs (`[0.5, 0.5]`).
- **Remediated Final Campaign Run:** Added the `5` missing behavioral assertions in `tests/test_forensic_runtime_security.py` and `tests/test_forensic_calibration_tdd.py` and routed `M05-PY-20` cleanly -> **`32 / 32` killed (`100.0%`)**, zero surviving mutants.
