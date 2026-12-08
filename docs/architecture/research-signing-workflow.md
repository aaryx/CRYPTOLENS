# CRYPTOLENS Research Creator Signing & Future Watermark Ordering (`M02-T09`)

**Module:** `crates/cryptolens-provenance/src/signing.rs`  
**CLI Helper:** `cryptolens-fixtures sign --input <src> --output <dst> --cert <pem> --key <pem>`

## 1. Security & Separation Guarantees

- **Dedicated Research PKI Only:** Signed fixtures use caller-supplied ephemeral or research `*.test` ECDSA P-256 keys generated solely at runtime or inside test harnesses (`cryptolens_research_ca.test`).
- **Zero Key Persistence:** Private keys are accepted in memory (`&[u8]`) during fixture creation and discarded after test/fixture runs. Zero `*.pem` or `*.key` private key files may be committed to Git (`.gitignore` enforced + verified in automated privacy scans).
- **Non-Destructive Signing:** `sign_research_asset` reads the original asset bytes immutably via `&[u8]` and writes a distinct output `Vec<u8>`, preserving original SHA-256 input hashes.
- **Explicit Research Profile Segregation:** When verified via `TrustPolicyConfig::research_only_default`, `production_trusted` is unconditionally `false`.

## 2. Ordering Constraint for Future Proactive Watermarking (Mission 03+)

When Mission 03/04 integrates proactive pixel watermarking (`TrustMark` / `WAM`), the asset pipeline MUST execute strictly in this order:

1. **Pixel Watermark Embedding First:** Embed the watermark payload (or provenance recovery binding) into pixels *before* computing final media container hashes.
2. **Manifest Assembly & Hard Binding Second:** Compute `c2pa.hash.data` / `c2pa.hash.boxes` and `c2pa.soft_binding` over the **already-watermarked** bytes, declaring both `c2pa.actions` (`c2pa.watermarked`) and binding metadata.
3. **Final COSE Signature Last:** Sign the claim over the post-watermark hard binding. Embedding a pixel watermark *after* C2PA signing breaks `c2pa.hash.data` (`assertion.dataHash.mismatch`) immediately.
