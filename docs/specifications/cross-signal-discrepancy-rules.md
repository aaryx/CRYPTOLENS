# Cross-Signal Discrepancy & Non-Contradiction Rules (`M06-T06`)

This specification defines the exact machine-evaluated predicates mapping four-signal combinations to `v2` discrepancy classes across both Python (`src/cryptolens_ref/`) and Rust (`crates/cryptolens-policy/`):

1. **Coexistence Principle (`CF-03`, `CF-08`):**
   - Condition: `spatial_proof == "ALL_TILES_INTACT"` AND `forensic_suspicion == "ELEVATED_ANOMALY_CALIBRATED"`.
   - Classification: `SCOPE_DIFFERENCE_NON_CONTRADICTORY` (`is_logical_contradiction = false`, severity `MODERATE`).
   - Required rationale: *"Candidate image matches its authenticated spatial reference commitment, while passive statistical analysis flagged anomalous local residuals (consistent with pre-commitment historical editing in the reference or a benign processing false positive)."*
2. **Cryptographic vs. Heuristic Non-Cancellation (`CF-02`, `CF-04`, `CF-09`):**
   - Condition: `HARD_BINDING_BROKEN`, `SPATIAL_VIOLATION_*`, or `WATERMARK_REGISTRY_INTEGRITY_FAILED` alongside `LOW_ANOMALY`.
   - Classification: `CROSS_SIGNAL_DISCREPANCY` (`is_logical_contradiction = false`, severity `CRITICAL`/`HIGH`). Passive cleanliness NEVER lowers cryptographic integrity severity (`INV-03`).
3. **Origin Assertive Clash & Transplantation (`CF-01`, `CF-07`):**
   - Condition: Trusted human origin assertion vs. AI-generation watermark (`CF-01`), OR recovered provenance watermark + `SPATIAL_VIOLATION_*` (`CF-07`).
   - Classification: `FORMAL_CONTRADICTION` (`is_logical_contradiction = true`, severity `CRITICAL`).
4. **Shared-Ancestor Independence Guard (`M06-T04`):**
   - When `WATERMARK_OUTPUT` locator resolves `C2PA_MANIFEST` which embeds `SPATIAL_INTEGRITY_PROOF`, dependency graph traversal collapses their provenance root onto a single signer/manifest cluster (`shared_manifest_id`), emitting a note that recovered manifest assertions and embedded reference commitments do **not** represent independent corroborators of creator identity.
