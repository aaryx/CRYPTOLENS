# Mission 11 BASTION — Model Integrity & Supply-Chain Governance Audit (`M11-T23`)

**Files Hardened & Verified:** `crates/cryptolens-engine/src/models.rs`, `src/cryptolens_ref/watermark/backend.py`, `src/cryptolens_ref/forensics/backend.py`, `web/src/model_registry.ts`, `models/model-lock.json`.

## 1. Audited Controls & Hardening

1. **Zero Pickle Deserialization (`CWE-502`):** Runtime inference rejects `.pt` / `.pth` / `.ckpt`; strictly validates `.onnx` weights against SHA-256 digests pinned in `models/model-lock.json`.
2. **Symlink, Reparse, Traversal & Size Guards (`M11-T23`):**
   - `models.rs`: Added `is_reparse_or_symlink` checks and `MAX_MODEL_FILE_BYTES = 512 MiB` caps before file read in `check_file_hash` and `provision_verified_local_model`, plus CSPRNG+PID `create_new(true)` temporary staging (`ModelTempGuard`). Added `parse_and_validate_model_lock_json` shared in-memory validator for `fuzz_model_lock`.
   - `forensics/backend.py`: Enforces symlink rejection (`MODEL_SYMLINK_REJECTED`), path-traversal/internal-dotdot checks (`MODEL_PATH_TRAVERSAL` — verified by Hypothesis/pytest + `M11-MUT-10`), `1 GiB` hard ceiling alongside exact pinned `size_bytes` (`275,707,211 B` `TruFor`, `372,244,497 B` `SAFIRE` verified cleanly), forbidden `.data` sidecar checks, and exact SHA-256 verification before `ort.InferenceSession`.
   - `watermark/backend.py`: Enforces symlink rejection and `128 MiB` cap alongside pinned `model-lock.json` SHA-256 verification.
3. **License & Tier Isolation:**
   - Research-only `trufor-research-v1` remains blocked by `cryptolens models provision` (exit `4`) and `OfflineForensicOnnxBackend(allow_research_models=False)`.
   - All 5 local model artifacts pass `--verify-only` checks and remain excluded from Git history and `dist/` zips.
