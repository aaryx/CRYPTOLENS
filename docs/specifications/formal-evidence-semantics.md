# CRYPTOLENS Formal Evidence Semantics (`M06-T03` / `v2.0`)

**Primary Skills:** `cryptolens-evidence-fusion`, `cryptolens-applied-cryptography`, `cryptolens-research-integrity`

## 1. Epistemic Classification & Scope Separation

CRYPTOLENS strictly prohibits treating heterogeneous verification outputs as exchangeable numerical scores. Every `EvidenceRecord` binds to an **epistemic tier**, **proposition predicate**, **subject/asset identity**, **spatial scope**, and **temporal scope**:

| Epistemic Tier | Underlying Sources | Determinism & Semantics | May Falsify Current Asset Integrity? |
|---|---|---|---|
| `CRYPTOGRAPHIC_FACT` | `c2pa` COSE signature, hard hash (`c2pa.hash.*`) | Deterministic cryptographic relation against stated key & bytes | **Yes** (`INVALID_BINDING` / `HARD_BINDING_BROKEN`) |
| `TRUST_POLICY_OBSERVATION` | X.509 path, EKU, anchor set, TSA token, revocation check | Deterministic policy judgment over certificate & offline freshness | Modifies signer trust only; never certifies factual truth |
| `SIGNER_ASSERTION` | `c2pa.actions`, IPTC digital source type | Authenticated *claim by signer*, NOT verified ground truth (`Rule 6`) | Contradicts incompatible assertions (`CF-01`) |
| `SPATIAL_INTEGRITY_PROOF` | SHA-256 domain-separated tile Merkle tree + canonical profile | Deterministic comparison of candidate tiles vs. authenticated reference root | **Yes**, for non-`ROOT_ONLY` proofs (`SPATIAL_VIOLATION_LOCALIZED`) |
| `WATERMARK_OUTPUT` | TrustMark Q / DCT-QIM + BCH(100,61,5) + offline registry | Proactive statistical locator extraction (`SEC-M05-01` binds to signed manifest) | Registry binding mismatch flags conflict (`CF-07`, `CF-09`) |
| `PASSIVE_FORENSIC_PREDICTION` | Classical filters + SAFIRE / TruFor ONNX localizers | Statistical visual residual inference (`Rule 8`); vulnerable to blur/rotation shift | **Never alone** (`INV-09`); subject to calibrated abstention |
| `OPERATIONAL_STATE` | Parser limits, ONNX runtime checks, offline lock guard | Infrastructure / resource execution state (`UNSUPPORTED`, `FAILED`, `UNAVAILABLE`) | **Never** silently downgraded to clean `PASS` (`INV-11`) |

## 2. Four-Valued Belnap-Inspired Claim Semantics (`M06-T05`)

For any uniquely typed proposition $P = (\text{predicate}, \text{asset\_id}, \text{reference\_id}, \text{spatial\_scope}, \text{temporal\_scope})$:

$$\mathrm{Eval}(P) = \begin{cases}
\mathsf{NEITHER} & \text{if } S_{\text{ind}}(P) = 0 \land O_{\text{ind}}(P) = 0 \\
\mathsf{SUPPORTED\_ONLY} & \text{if } S_{\text{ind}}(P) > 0 \land O_{\text{ind}}(P) = 0 \\
\mathsf{OPPOSED\_ONLY} & \text{if } S_{\text{ind}}(P) = 0 \land O_{\text{ind}}(P) > 0 \\
\mathsf{BOTH\_SUPPORTED\_AND\_OPPOSED} & \text{if } S_{\text{ind}}(P) > 0 \land O_{\text{ind}}(P) > 0
\end{cases}$$

where $S_{\text{ind}}(P)$ and $O_{\text{ind}}(P)$ count **dependency-deduplicated independent support/opposition clusters** (`M06-T04`), preventing duplicate copies or single shared-manifest chains from inflating counts. Unavailable, unsupported, failed, or abstained records contribute to explicit uncertainty denominators rather than either pole (`SUPPORTS` / `OPPOSES`).

## 3. Orthogonal Non-Contradiction Guarantees

The following propositions act over **disjoint predicates or temporal scopes** and MUST NOT be merged into logical contradiction:
1. `HISTORICAL_LINEAGE_INTACT == OPPOSED` (corrupt ingredient) vs. `CURRENT_HARD_BINDING_INTACT == SUPPORTED` (current re-sign valid).
2. `DECLARED_ORIGIN_SYNTHETIC == SUPPORTED` (signer-declared AI content) vs. `CURRENT_HARD_BINDING_INTACT == SUPPORTED` (`valid synthetic C2PA` is consistent provenance).
3. `SPATIAL_REFERENCE_MATCH == SUPPORTED` (candidate identical to reference) vs. `PASSIVE_VISUAL_ANOMALY == SUPPORTED` (historical edit inside reference OR benign false positive; classified `SCOPE_DIFFERENCE_NON_CONTRADICTORY`, `CF-08`).
4. `CRYPTOGRAPHIC_FACT == ABSENT` ($\mathsf{NEITHER}$) NEVER implies `OPPOSED` for integrity (`Rule 7`).
