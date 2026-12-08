# CRYPTOLENS C2PA Feasibility Report (`M01-T07`)

- **SDK & Tool Versions**: `c2pa-python 0.39.1` (`c2pa-rs 0.92.4`), `c2patool 0.29.0`, `cryptography 51.0.1`
- **PKI Hygiene**: Ephemeral research-only ECDSA P-256 CA and leaf keys generated in memory (`*.test` subjects); zero private keys written to disk or committed.
- **Offline Privacy Mode**: `ocsp_fetch: false`, `remote_manifest_fetch: false`.
- **Fixture Generator**: [run_c2pa_feasibility.py](./run_c2pa_feasibility.py) | **Raw Output**: [c2pa_feasibility_results.json](./c2pa_feasibility_results.json)

## Executed 13-Scenario Verification Ledger

| Case ID | Fixture | Observed `c2pa-rs` State | `c2patool` Exit | Key Validation Codes / Outcome | CRYPTOLENS Policy Mapping |
|---|---|---|---|---|---|
| `C2PA-01` | `01_unsigned.jpg` | `ManifestNotFound` | `1` | No JUMBF box | `NO_PROVENANCE` (`ABSENT`, not tampered) |
| `C2PA-02` | `02_unsigned.png` | `ManifestNotFound` | `1` | No JUMBF box | `NO_PROVENANCE` (`ABSENT`, not tampered) |
| `C2PA-03` | `03_signed_research_trusted.jpg` | `Trusted` (pinned research CA) | `0` | `claimSignature.validated`, `assertion.dataHash.match`, `signingCredential.ocsp.skipped` | `VERIFIED_PROVENANCE` (`TRUSTED_OFFLINE_UNCHECKED`) |
| `C2PA-04` | `03_signed_research_trusted.jpg` (default trust store) | `Valid` | `0` | Signature math valid; `signingCredential.untrusted` | `UNTRUSTED_SIGNER` |
| `C2PA-05` | `05_modified_signed.jpg` | `Invalid` | `0` | `assertion.dataHash.mismatch` (1-byte entropy flip) | `INVALID_PROVENANCE` (`HARD_BINDING_BROKEN`) |
| `C2PA-06` | `06_stripped_manifest.jpg` | `ManifestNotFound` | `1` | JUMBF stripped by JPEG re-save | `NO_PROVENANCE` |
| `C2PA-07` | `07_malformed_manifest.jpg` | `Verify: unexpected end of file` | `1` | Corrupted JUMBF box bytes | `MALFORMED_MANIFEST` (`INVALID_PROVENANCE`) |
| `C2PA-08` | `08_invalid_cert_chain.jpg` | `Valid` | `0` | Non-CA intermediate (`BasicConstraints ca=False`); `signingCredential.untrusted` | `UNTRUSTED_SIGNER` |
| `C2PA-09` | `09_valid_sig_untrusted_signer.jpg` | `Valid` | `0` | Valid Rogue CA chain absent from trust store; `signingCredential.untrusted` | `UNTRUSTED_SIGNER` |
| `C2PA-10` | `10_declared_synthetic.jpg` | `Trusted` (pinned research CA) | `0` | `trainedAlgorithmicMedia` assertion preserved | `VERIFIED_PROVENANCE` + AI disclosure |
| `C2PA-11` | `11_authorized_edit_history.jpg` | `Trusted` (pinned research CA) | `0` | `parentOf` ingredient validated (`ingredient.manifest.validated`), `c2pa.cropped` | `VERIFIED_PROVENANCE` |
| `C2PA-12` | `03_signed_research_trusted.jpg` (offline) | `Trusted` (pinned research CA) | `0` | `signingCredential.ocsp.skipped` surfaced | `TRUSTED_OFFLINE_UNCHECKED` (explicit offline limitation) |
| `C2PA-13` | `13_ihdr_pixel_bomb.png` | N/A (pre-rejected) | `1` | Bounded pre-check rejected `100000x100000` PNG (`> 24MP`) before decode | `ANALYSIS_FAILED` (`FAILED_DECOMPRESSION_PIXEL_BOMB`) |

## Key Empirical Takeaways

1. `c2pa-rs` returns `validation_state == "Valid"` (not `"Invalid"`) when cryptographic signature math passes on an untrusted or non-CA certificate chain; callers that naively treat `"Valid"` as `"Trusted"` suffer a critical PKI trust bug (`C2PA-04`, `C2PA-08`, `C2PA-09`).
2. `c2pa-rs` returns `validation_state == "Trusted"` under offline `ocsp_fetch=False` while emitting `signingCredential.ocsp.skipped` in `informational` codes (`C2PA-12`). CRYPTOLENS's `trust.py` explicitly maps missing stapled revocation in `offline_strict` to `TRUSTED_OFFLINE_UNCHECKED`.
3. `c2patool` returned exit `0` even on `C2PA-05` (`Invalid` hard binding) because it outputs JSON validation results rather than using non-zero exit codes for semantic validation failure—verifying that automated callers MUST parse structured validation codes, not rely solely on process exit codes!
