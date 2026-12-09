# CRYPTOLENS Watermark Security Semantics (`M04-T04`)

## Normalized Watermark Evidence States

| Normalized State | Trigger Condition | Permitted Inference | Strictly Prohibited Inference |
|---|---|---|---|
| **`WATERMARK_DETECTED`** | Verified ONNX or classical decoder returns valid packet (`BCH` decode OK or calibrated score >= threshold) | Image pixels contain a signal consistent with scheme `S` and raw bits `b` | Proof of scene authenticity, creator identity, or pixel unmodified status |
| **`WATERMARK_NOT_DETECTED`** | Verified decoder executed cleanly within bounds and found no valid watermark packet | Selected detector did not recover its watermark from supplied candidate pixels | Proof of watermark stripping, AI tampering, or unauthorized editing |
| **`PAYLOAD_DECODE_FAILED`** | Presence/logits unstable or BCH ECC failed (`bitflips == -1`) or byte padding check failed | Decoder could not recover a valid structured payload | Claiming payload ID or asserting deliberate corruption |
| **`IDENTIFIER_UNRESOLVED`** | Valid decoded locator returned 0 matching records in local offline registry | Local registry lacks provenance history for this locator (offline lookup only; zero remote fetch) | Assuming forged identifier or missing origin globally |
| **`IDENTIFIER_AMBIGUOUS`** | Decoded locator matched `>= 2` distinct registry entries | Exact collision or duplicate registration exists; manual/spatial disambiguation needed | Picking arbitrary first record silently |
| **`REFERENCE_RECORD_UNTRUSTED`** | Registry resolved manifest whose X.509 signer fails `TrustPolicyConfig` | Historical record exists, but signing credential is untrusted/revoked/expired | Treating recovered assertion metadata as trusted proof |
| **`RECOVERED_PROVENANCE_VALIDATED`** | Resolved historical manifest passes C2PA signature + trusted offline PKI (`reference_asset` verified historically) | Original asset $I_0$ at signing time held valid provenance $M_0$ | Proof that current candidate bytes match $I_0$ without hard/spatial verification |
| **`CURRENT_ASSET_BINDING_MISMATCH`** | Active candidate lacks or fails `c2pa.hash.data`, even when historical $M_0$ validates | Current file container/pixels differ from original signed file $I_0$ | Treating historical recovery as active C2PA pass |
| **`WATERMARK_PROVENANCE_CONFLICT`** | Active valid C2PA soft-binding or digital-source claim contradicts decoded watermark locator/kind | Conflicting provenance signals present (`CONFLICTING_EVIDENCE`) | Silent averaging or erasing stronger cryptographic evidence |
| **`WATERMARK_ANALYSIS_UNAVAILABLE`** | Model missing, SHA-256 lock mismatch, unsupported transform/profile, or runtime error | Watermark subsystem did not run safely | Converting operational failure into `WATERMARK_NOT_DETECTED` |
