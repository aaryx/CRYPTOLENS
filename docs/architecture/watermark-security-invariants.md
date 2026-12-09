# CRYPTOLENS Watermark Security Invariants (`M04-T04`)

- **`INV-WM-01` (Detection != Authenticity):** A decoded watermark never proves media authenticity, human capture truthfulness, or absence of edits.
- **`INV-WM-02` (Absence != Manipulation):** `WATERMARK_NOT_DETECTED` never implies adversarial removal or manipulation (`Rule 7` extension).
- **`INV-WM-03` (ECC != Cryptography):** BCH error-correction validity establishes coding parity only, never cryptographic origin authentication (`Rule 10`).
- **`INV-WM-04` (Historical Recovery != Current Integrity):** A valid signature on a registry-recovered historical manifest applies strictly to historical reference $I_0$, never certifying unmodified current candidate bytes $I'$ without exact byte or spatial Merkle verification.
- **`INV-WM-05` (Locator Non-Attribution):** Transferable short numeric locators (e.g., 48-bit random IDs) are lookup keys only; identity attribution derives strictly from cryptographic signatures over retrieved manifests under PKI trust policy.
- **`INV-WM-06` (No Silent Collision Overwrite & Ambiguity Visibility):** Local registries MUST reject silent overwrites of existing `(protocol_version, namespace_id, locator_hex)` tuples with mismatched hashes, and MUST surface `IDENTIFIER_AMBIGUOUS` when `>= 2` candidate references exist.
- **`INV-WM-07` (Offline Model Integrity & Pickle Ban):** Inference sessions MUST refuse initialization if ONNX artifacts fail exact SHA-256 verification against `models/model-lock.json` or reference unsafe external paths (`..`), and runtime paths MUST forbid `torch.load` / `pickle` (`CWE-502`).
- **`INV-WM-08` (Privacy & Network Isolation):** Registry lookups, watermark inference, and recovered manifest checks MUST emit zero network requests under offline policy; persistent provenance watermark embedding requires explicit `creator_opt_in = true`.
- **`INV-WM-09` (Crypto Precedence Preservation):** Unavailable, failed, clean, or conflicting watermark hints MUST NEVER erase or downgrade `INVALID_PROVENANCE` or `SPATIAL_INTEGRITY_VIOLATION`.
