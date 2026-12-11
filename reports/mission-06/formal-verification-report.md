# Formal Properties, Model-Checking & Differential Parity Report (`M06-T12`, `M06-T13`)

**Status:** `[VERIFIED]` — Bounded exhaustive state verification, Hypothesis property tests, 26-archetype differential Python $\leftrightarrow$ Rust v2 parity, and Rust `proptest` order invariance passed on compiled code.

---

## 1. Machine-Checkable Formal Specification & Invariants (`M06-T12`)

Implemented in [`docs/specifications/formal-evidence-semantics.md`](file:///d:/Project/CRYPTOLENS/docs/specifications/formal-evidence-semantics.md) and checked systematically in [`tests/test_m06_formal_invariants.py`](file:///d:/Project/CRYPTOLENS/tests/test_m06_formal_invariants.py):

1. **INV-01 — Epistemic Tier Isolation:** Probabilistic passive predictions (`PASSIVE_FORENSIC_PREDICTION`) and watermark detectors (`WATERMARK_OUTPUT`) can **never** flip `CURRENT_HARD_BINDING_INTACT`, `SIGNER_CREDENTIAL_TRUSTED`, or `SPATIAL_REFERENCE_MATCH`, and can never mask an established violation.
2. **INV-02 — Absence $\neq$ Invalidity:** `ABSENT`, `UNAVAILABLE`, and `UNSUPPORTED` map exclusively to Belnap $\bot$ (`NEITHER`) rather than `OPPOSES`, preserving `independent_oppose_count == 0`.
3. **INV-03 — Symmetric & Asymmetric Conflict Non-Explosion:** Belnap contradictions ($\top$ = `BOTH_SUPPORTED_AND_OPPOSED`) remain isolated to their conflict predicate without contaminating unaffected predicates (`abstained_count`, `HISTORICAL_LINEAGE_INTACT`).
4. **INV-04 — Non-Concealment Under Selective Abstention:** Across the finite product domain of cryptographic status $\times$ signer trust $\times$ spatial proof $\times$ watermark state $\times$ passive suspicion $\times$ dependency-graph health (**`576` exhaustive reachable states** in `test_m06_formal_invariants.py`), **`0` counterexamples** existed where `HARD_BINDING_BROKEN`, `REVOKED_SIGNER`, `SPATIAL_VIOLATION_LOCALIZED`, `ROOT_ONLY_BROKEN_UNLOCALIZABLE`, or `is_logical_contradiction == True` permitted `abstention_triggered == True` or `"ABSTAIN"`.
5. **INV-05 — Idempotence & Permutation Invariance:** Tested under Hypothesis randomized shuffles (`@given(...)`) in Python and `proptest!` in Rust (`proptest_v2_reconcile_is_order_invariant`), confirming identical `dependency_graph`, `claim_states`, `discrepancies`, and `selective_decision` under arbitrary `EvidenceRecord` orderings.
6. **INV-06 — Bounded Dependency Corroboration:** Cloning or deriving $N$ duplicate assertions from one root `evidence_id`, `shared_manifest_id`, or `shared_anchor_id` always yields `independent_support_count == 1`.

---

## 2. Python $\leftrightarrow$ Rust Differential Parity (`M06-T13`)

Verified via [`tests/differential/test_m06_v2_fusion_parity.py`](file:///d:/Project/CRYPTOLENS/tests/differential/test_m06_v2_fusion_parity.py) comparing `cryptolens_ref.fusion_v2.reconcile_v2` against compiled release CLI `target/release/cryptolens-fixtures reconcile-v2-json` AND validating every output against [`schemas/claim-graph.v2.schema.json`](file:///d:/Project/CRYPTOLENS/schemas/claim-graph.v2.schema.json) (`Draft 2020-12`):

- **Original Targeted Parity Cases:** `4` core parity vectors (corroboration collapse, cycle/dangling + violation precedence, untrusted signer vs OOD passive, CF-07/CF-09 watermark clashes).
- **Full Adversarial Casebook Differential Parity:** All **`66` scenarios** in [`experiments/hybrid-fusion/adversarial_casebook_m06.json`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/adversarial_casebook_m06.json) executed across both Python and Rust v2 engines — verifying exact equality on `dependency_graph`, `selective_decision`, all Belnap `claim_states`, all `discrepancies`, and `v1_compatibility_report.primary_summary`.
