# Formal Evidence Ontology, Dependency Graph & Paraconsistent Reasoning Review (`M06-T02`–`M06-T06`, `M06-T08`)

**Status:** `[VERIFIED]` — Implemented and cross-verified across Python reference engine (`dependency_graph.py`, `fusion_v2.py`), Rust engine (`cryptolens-policy`), Draft 2020-12 schema (`schemas/claim-graph.v2.schema.json`), and differential/property/exhaustive tests.

---

## 1. Epistemic Literature Comparison (`M06-T02`)

Prior evidence frameworks reviewed (DOIs verified in [`research/bibliography/references.bib`](file:///d:/Project/CRYPTOLENS/research/bibliography/references.bib); detailed matrix in [`research/literature/formal-evidence-fusion-review.md`](file:///d:/Project/CRYPTOLENS/research/literature/formal-evidence-fusion-review.md)):

| Formalism | Primary Citation | Strength in Media Forensics | Rejection / Adaptation Decision in CRYPTOLENS |
|---|---|---|---|
| **Four-Valued Paraconsistent Logic** | Belnap (1977) `[Belnap1977FourValued]` | Cleanly isolates $(T, F, \top, \bot)$ — preserving explicit contradiction $\top$ (`BOTH_SUPPORTED_AND_OPPOSED`) and missing evidence $\bot$ (`NEITHER`) without explosion. | **Adopted for per-predicate claim state representation.** |
| **Subjective Logic** | Jøsang (2016) `[Josang2016SubjectiveLogic]` | Explicit uncertainty mass $u$ + dogmatism modeling, **however** fusing binary cryptographic hard facts into real-valued $[b, d, u]$ belief triples risks equating hash verification with probabilistic confidence. | **Not used as scalar combiner;** domain isolation kept discrete via epistemic tiers. |
| **Dempster–Shafer Theory** | Shafer / Yager (1976) | Captures conflict mass $K$, yet classic Dempster normalization collapses unintuitively under high conflict ($K \to 1$) and hides *which* claims clashed. | **Rejected for primary decision rule;** explicit rule-based conflict preservation used instead. |
| **Possibility Theory** | Dubois & Prade (1988) `[Dubois1988Possibility]` | Distinguishes possibility $\Pi$ from necessity $N$. | Complements epistemic scope isolation; rule-based lattice preferred for auditability. |

---

## 2. Claim Ontology v2 (`M06-T03`)

Implemented in [`docs/specifications/claim-ontology-v2.md`](file:///d:/Project/CRYPTOLENS/docs/specifications/claim-ontology-v2.md) and [`schemas/claim-graph.v2.schema.json`](file:///d:/Project/CRYPTOLENS/schemas/claim-graph.v2.schema.json):

- **Ten Separated Predicates:** `CURRENT_HARD_BINDING_INTACT`, `HISTORICAL_LINEAGE_INTACT`, `SIGNER_CREDENTIAL_TRUSTED`, `DECLARED_ORIGIN_HUMAN_CAPTURE`, `DECLARED_ORIGIN_SYNTHETIC`, `SPATIAL_REFERENCE_MATCH`, `WATERMARK_LOCATOR_RECOVERED`, `WATERMARK_REGISTRY_BOUND`, `PASSIVE_VISUAL_ANOMALY`, `OPERATIONAL_PIPELINE_HEALTHY`.
- **Mandatory Separation:** Creation-time assertions, offline PKI policy checks, historical parent ingredients, and current-asset integrity occupy distinct `(predicate, temporal_scope, spatial_scope)` claim buckets so a valid parent fails without poisoning current-asset integrity, and vice versa.

---

## 3. Bounded Cycle-Safe Evidence Dependency Graph (`M06-T04`)

Implemented symmetrically in [`src/cryptolens_ref/dependency_graph.py`](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/dependency_graph.py) and [`crates/cryptolens-policy/src/dependency_graph.rs`](file:///d:/Project/CRYPTOLENS/crates/cryptolens-policy/src/dependency_graph.rs):

- **Hard Security Bounds:** `MAX_GRAPH_NODES = 256`, `MAX_GRAPH_EDGES = 512`, `MAX_TRAVERSAL_DEPTH = 32` — checked upfront before DFS/ancestor resolution (`CWE-400` / `CWE-674` DoS prevention).
- **Deterministic 3-Color Cycle Detection + Validation:** Flags self-loops, non-list `dependency_ids`, dangling/missing parent references, and back-edge cycles (`OP-01_CYCLIC_OR_MISSING_DEPENDENCY`).
- **Corroboration Deduplication:** Derived assertions (`dependency_ids`), shared C2PA manifests (`shared_manifest_id`), shared trust roots (`shared_anchor_id`), and correlated passive branches (`model_family`) collapse to a single `independence_group_id` so redundant clones yield `independent_support_count == 1`.

---

## 4. Discrepancy Taxonomy v2 & Asymmetric Abstention (`M06-T06`, `M06-T08`)

Implemented in [`src/cryptolens_ref/fusion_v2.py`](file:///d:/Project/CRYPTOLENS/src/cryptolens_ref/fusion_v2.py) and [`crates/cryptolens-policy/src/fusion_v2.rs`](file:///d:/Project/CRYPTOLENS/crates/cryptolens-policy/src/fusion_v2.rs):

1. **Logical Contradictions (`CF-01`, `CF-05`, `CF-07`):** Escalate to `CONFLICTING_EVIDENCE` / established violation; cannot be averaged away.
2. **Scope Differences (`CF-03`, `CF-08`):** `is_logical_contradiction = false`; preserved explicitly in `discrepancies` without falsifying verified C2PA or spatial proofs.
3. **Trust Policy Violations (`TP-01`):** Enforces that valid mathematical signatures with `UNTRUSTED`, `EXPIRED` (without TSA), or `REVOKED` chains NEVER upgrade to `VERIFIED_PROVENANCE`.
4. **Operational Anomaly (`OP-01`):** Cyclic or dangling dependency graphs force `ABSTAIN` (`DEPENDENCY_GRAPH_ANOMALY`), **except** when an established hard violation exists.
5. **Non-Concealment Invariant (`P(ABSTAIN | established_violation) = 0`):** Whenever `HARD_BINDING_BROKEN`, `REVOKED_SIGNER`, spatial integrity breach, or `is_logical_contradiction` is established, `abstention_triggered` is guaranteed `False` even if ML sub-models abstain (`DEGRADED_OR_OOD_ABSTAINED`) or dependency graphs fail.
