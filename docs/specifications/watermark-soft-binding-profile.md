# CRYPTOLENS C2PA Soft-Binding & Watermark Recovery Profile (`M04-T08`)

## 1. C2PA Specification Alignment vs. Custom Research Extensions

| Component | Standard Status | C2PA / CRYPTOLENS Representation | Role & Security Boundary |
|---|---|---|---|
| `c2pa.soft-binding` Assertion | Standard C2PA Technical Spec Assertion | `{"alg": "com.adobe.trustmark.Q", "blocks": [{"scope": {}, "value": "<schema>*<bitstring>"}]}` | Carries declared lookup key inside signed manifest; verified alongside `c2pa.hash.data`, never replaces hard bindings. |
| `c2pa.actions.v2` (`c2pa.watermarked`) | Standard C2PA Action | `"action": "c2pa.watermarked"` paired with `c2pa.created` & declared `digitalSourceType` | Signer-asserted watermark embedding event. |
| `org.cryptolens.spatial.commitment.v1` | Custom CRYPTOLENS Research Assertion (M03) | Merkle commitment built strictly from finalized watermarked pixels before signing | Enables post-recovery spatial verification if detached leaves/proofs remain available. |
| Local Registry Lookup & Recovery | Offline CRYPTOLENS Research Extension | Local `registry_index.v1.json` (instead of remote `/.well-known/c2pa-soft-binding-resolution`) | Preserves `TB-5` zero-egress privacy; remote Soft Binding API resolution deferred to optional online consent profiles. |

## 2. Non-Circular Pre-Signing Embedding Order

To guarantee `c2pa.hash.data` does not invalidate watermark pixels AND spatial commitments match signed container pixels without circular dependencies:
1. Embed TrustMark Q payload into pixels (`encode`) -> serialize candidate pixel container.
2. Decode watermark directly from serialized image bytes to verify survival.
3. Compute canonical spatial Merkle commitment + `FullAuthenticatedLeaves` digest from those finalized pixels (`M03-T05`/`T06`).
4. Embed `c2pa.actions.v2`, `c2pa.soft-binding`, and `org.cryptolens.spatial.commitment.v1` in manifest JSON and sign into target container.
5. Independently verify signed output for: C2PA hard-binding pass, TrustMark recovery pass, and Spatial `ALL_TILES_INTACT` pass (`c2pa.hash.data` excludes JUMBF box bytes, keeping pixel hash invariant).
