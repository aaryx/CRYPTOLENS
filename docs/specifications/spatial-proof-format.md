# CRYPTOLENS Spatial Proof Format & Verification Modes (`M03-T07`)

See [spatial-commitment.v1.schema.json](../../schemas/spatial-commitment.v1.schema.json) and [spatial-proof.v1.schema.json](../../schemas/spatial-proof.v1.schema.json).

## Proof Modes

| `proof_mode` | Required Material | Authentication Gate Before Comparison | Output States Permitted |
|---|---|---|---|
| `ROOT_ONLY` | `commitment` only (`leaf_hashes` & `selective_proofs` omitted/empty) | Checks geometry & `candidate_root == commitment.merkle_root` | `ROOT_ONLY_INTACT` (all tiles implicitly intact) OR `ROOT_ONLY_BROKEN_UNLOCALIZABLE` (0 tile coords!) |
| `FULL_AUTHENTICATED_LEAVES` | `leaf_hashes` of exact length `commitment.tree_size` | Computes `MTH(leaf_hashes)` under RFC 9162 §2.1 & checks equality with `commitment.merkle_root` | Every tile classified cleanly as `VERIFIED_UNCHANGED` or `VERIFIED_REFERENCE_MISMATCH`; invalid proof fails cleanly without localization |
| `SELECTIVE_AUTHENTICATED_PROOFS` | Unique `(row, col)` proof items, each carrying `reference_leaf_hash` + bounded `audit_path` (`len <= 32`) | Verifies exact `(index, tree_size)` RFC 9162 path from `reference_leaf_hash` to `commitment.merkle_root` BEFORE comparing `candidate_leaf[index]` | Queried valid -> `VERIFIED_UNCHANGED` / `VERIFIED_REFERENCE_MISMATCH`; bad proof -> `INVALID_PROOF`; unqueried -> `UNKNOWN_REGION` |
