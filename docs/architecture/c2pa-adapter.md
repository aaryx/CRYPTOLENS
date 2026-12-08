# CRYPTOLENS Native C2PA Verification Adapter (`M02-T05`)

**Crate:** `crates/cryptolens-provenance`  
**SDK Pin:** `c2pa = "0.92.5"` (`default-features = false, features = ["rust_native_crypto"]`)

## 1. Design Principles

1. **Bounded Memory-Stream Ingestion Only:** Media bytes pass through `ingestion::inspect_media_bytes` first (magic verification, extension parity check, bounded header width/height/pixel caps, truncated segment bounds) before `c2pa::Reader::from_context(ctx).with_stream(format, Cursor::new(bytes))` ever parses JUMBF.
2. **Never Decide Authenticity From `ValidationState` or CLI Exit Codes:**
   - The adapter inspects raw `StatusCodes` (`success`, `informational`, `failure`), `ingredient_deltas`, claim signatures, hard bindings, timestamp status, revocation status, and assertions directly.
   - `ValidationState::Valid` + `signingCredential.untrusted` produces `VERIFIED_BINDING` + `UNTRUSTED_SIGNER` (never `VERIFIED_PROVENANCE`).
   - `signingCredential.ocsp.skipped` keeps `signer_trust` at `TRUSTED_OFFLINE_UNCHECKED` even when `ValidationState::Trusted` is returned by `c2pa-rs`.
   - `timeStamp.untrusted` / `timeStamp.mismatch` / `signingCredential.ocsp.inaccessible` inside `StatusCodes::informational` are explicitly extracted and never silently ignored.
3. **Compile-Time + Runtime Offline Enforcement:** Disables `default_http` and `fetch_remote_manifests` features at compile time AND configures `ocsp_fetch: false`, `remote_manifest_fetch: false`, and explicit user anchors at runtime.
4. **Independent Evidence Emissions:** Each inspection returns typed `EvidenceRecord` items (`CRYPTOGRAPHIC_FACT`, `TRUST_POLICY_OBSERVATION`, `SIGNER_ASSERTION`, optional `OPERATIONAL_STATE`) bound to `sha256:<digest>` of the exact byte buffer plus a bounded `ProvenanceGraph` (`M02-T07`).
