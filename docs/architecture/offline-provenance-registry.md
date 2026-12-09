# CRYPTOLENS Offline Provenance Registry Architecture (`M04-T08`)

**Primary Skills:** `cryptolens-c2pa-provenance`, `cryptolens-watermarking`, `cryptolens-privacy-engineering`, `cryptolens-pki-trust-policy`

## 1. Local-First Privacy-Preserving Design

- `OfflineProvenanceRegistry` (`src/cryptolens_ref/watermark/registry.py`) stores index records inside a local directory (`registry_index.v1.json`) alongside immutable historical C2PA-signed reference files/manifests (`manifests/`).
- **Zero External Requests:** Lookups resolve strictly against the local filesystem index (`IDENTIFIER_UNRESOLVED` on cache miss); C2PA `Context` disables `remote_manifest_fetch` and `ocsp_fetch`.
- **Import / Export:** `export_bundle()` writes deterministic sorted JSON snapshots for offline archival or custody handoff.

## 2. Integrity, Collision & Traversal Protections

1. **Tamper-Evident Schema Validation:** Every record matches `schemas/watermark-registry-record.v1.schema.json` (Draft 2020-12) and binds a deterministic canonical SHA-256 `record_sha256` plus `manifest_sha256` and `reference_asset_sha256`.
2. **Anti-Overwrite & Collision Surfacing (`INV-WM-06`):** Registering an existing `(protocol_version, namespace_id, locator_hex)` with differing `reference_asset_sha256` fails closed by default (`ValueError`); explicit multi-candidate collision logs (`allow_ambiguity_append=True`) force `lookup()` to return `IDENTIFIER_AMBIGUOUS` with all conflicting candidates rather than picking an arbitrary winner.
3. **Path Traversal Protection (`CWE-22`):** `manifest_relpath` and `spatial_proof_relpath` reject `..` components, leading separators, drive letters, and symlinks resolving outside `registry.root`.
4. **Independent Re-Verification (`INV-WM-04`):** Registry hits NEVER authenticate on lookup alone; `verify_recovered_record()` re-hashes on-disk bytes, validates the historical C2PA manifest against offline `trust_anchors_pem`, and reports `candidate_matches_reference_bytes` separately.
