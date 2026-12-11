# CRYPTOLENS Claim & Evidence Ontology (`claim-ontology-v2`)

**Schema Artifact:** [`schemas/claim-graph.v2.schema.json`](../../schemas/claim-graph.v2.schema.json)  
**Compatibility Guarantee:** Every `cryptolens.evidence.v1` record remains deterministically liftable into `claim-ontology-v2` nodes with explicit default provenance, temporal scope, and optional `dependency_ids[]` (`M06-T03`).

## 1. Core Typed Claim Schema Fields

Each typed claim node represents a bounded proposition verified over an explicit scope:

| Field | Required | Allowed Domain / Semantics |
|---|---|---|
| `claim_id` | Yes | Deterministic identifier `[a-zA-Z0-9._:-]{1,128}` |
| `predicate` | Yes | `CURRENT_HARD_BINDING_INTACT`, `HISTORICAL_LINEAGE_INTACT`, `SIGNER_CREDENTIAL_TRUSTED`, `DECLARED_ORIGIN_HUMAN_CAPTURE`, `DECLARED_ORIGIN_SYNTHETIC`, `SPATIAL_REFERENCE_MATCH`, `WATERMARK_LOCATOR_RECOVERED`, `WATERMARK_REGISTRY_BOUND`, `PASSIVE_VISUAL_ANOMALY`, `OPERATIONAL_PIPELINE_HEALTHY` |
| `subject_id` | Yes | Target identifier (`asset_id` or parent ingredient hash / locator ID) |
| `asset_id` | Yes | `sha256:<64-hex>` cryptographic identity of inspected media bytes |
| `reference_id` | Optional | Authenticated reference `sha256:<64-hex>`, Merkle root, or 61-bit locator |
| `temporal_scope` | Yes | `CURRENT_ASSET`, `CREATION_TIME`, `HISTORICAL_INGREDIENT`, `OFFLINE_POLICY_TIME` |
| `spatial_scope` | Yes | `WHOLE_ASSET`, `TILE_SET`, `PIXEL_MASK`, `METADATA_BOX`, `FRAME_RANGE` |
| `verification_method` | Yes | Algorithm + model ID + profile identifier (`es256`, `merkle-sha256-v1`, `trustmark-Q-onnx`, `trufor-research-v1`, etc.) |
| `evidence_provenance` | Yes | Source `evidence_id`(s) and epistemic tier (`CRYPTOGRAPHIC_FACT` .. `OPERATIONAL_STATE`) |
| `trust_scope` | Yes | `EXPLICIT_USER_ANCHORS`, `RESEARCH_TEST_ANCHORS`, `OFFLINE_UNCHECKED_REVOCATION`, `UNTRUSTED_OR_SELF_SIGNED`, `STATISTICAL_CALIBRATION_ONLY`, `NOT_APPLICABLE` |
| `dependency_ids` | Yes | Upstream `evidence_id` / `claim_id` dependencies (`[]` if root observation) |
| `independence_group` | Yes | Ancestor/corroboration cluster ID preventing shared-manifest / shared-model inflation |
| `belnap_state` | Yes | `SUPPORTED_ONLY`, `OPPOSED_ONLY`, `BOTH_SUPPORTED_AND_OPPOSED`, `NEITHER` |
| `uncertainty` | Yes | Explicit non-scalar uncertainty record (`calibrated`, `calibration_ece`, `empirical_fpr`, `abstained`, `abstention_reason`, `unavailable_count`) |
| `limitations` | Yes | Non-empty disclosure list carried forward verbatim to final report |
