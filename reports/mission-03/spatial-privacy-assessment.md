# CRYPTOLENS Mission 03 — Spatial Privacy & Leakage Assessment (`M03-T16`)

**Primary Skills:** `cryptolens-privacy-engineering`, `cryptolens-spatial-integrity`, `gravitas-highstakes`, `verification-before-completion`

## 1. Local-Only Spatial Computation & Network-Denial Verification

- **Execution Mode:** All spatial canonicalization, tile Merkle tree construction, inclusion proof generation/verification, C2PA spatial assertion signing/verification, and visualization rendering operate in local memory (`offline_strict`, `network_egress_allowed: false`).
- **Loopback HTTP Canary Result ([run_spatial_offline_canary.py](file:///d:/Project/CRYPTOLENS/experiments/native-privacy/run_spatial_offline_canary.py)):**
  - Verified against compiled release binary `cryptolens-fixtures.exe` signing & verifying an asset whose leaf X.509 certificate embeds an HTTP `AuthorityInformationAccess` OCSP endpoint (`http://127.0.0.1:<port>/ocsp-canary`).
  - Canary self-test verified (`canary_self_test_passed: true`, HTTP 200 logged prior to target run).
  - Observed outbound HTTP requests during `spatial-sign` and `spatial-verify-c2pa`: **`0`** (`observed_outbound_http_requests: 0`).
  - Report leak assertions: **`private_key_leak_in_report: false`**, **`local_path_leak_in_report: false`** ([spatial_canary_results.json](file:///d:/Project/CRYPTOLENS/experiments/native-privacy/spatial_canary_results.json)).
- **Browser WASM Execution Scope:** The Chromium WASM probe ([run_browser_wasm_probe.py](file:///d:/Project/CRYPTOLENS/experiments/wasm-c2pa-probe/run_browser_wasm_probe.py)) executes over local loopback (`127.0.0.1`) serving static assets with zero external network origin calls.

## 2. Structural Privacy Risks Specific to Spatial Proofs

1. **Tile-Hash Memorization / Non-Anonymity Risk (`INV-SP-07`):**
   - Each leaf hash commits deterministically to exact tile pixels bound to `(reference_id, width, height, row, col, tree_size)`.
   - While SHA-256 is one-way (`leaf_hashes` do not recover arbitrary arbitrary photo contents by preimage inversion), **low-entropy regions** (solid fills, uniform sky, redacted black censor bars, watermarks, or repeating logos) have low min-entropy and can be tested by dictionary search if `reference_id`, geometry, and coordinate are known.
   - **Mitigation:** CRYPTOLENS documents that `FULL_AUTHENTICATED_LEAVES` and `SELECTIVE_AUTHENTICATED_PROOFS` are **not anonymized** or redacted pixel derivatives; `SELECTIVE_AUTHENTICATED_PROOFS` leaks sibling subtree digests (`audit_path`) along the path to unqueried regions. Do not share spatial proof bundles for confidential media unless disclosure of tile hashes and image geometry is authorized.
2. **Thumbnail & Metadata Stripping / Redaction:**
   - Spatial commitments bind canonical decoded `RGBA8` pixels **after** baking EXIF Orientation `1..=8`, so `spatial-commit` and `spatial-verify` do not leak raw EXIF GPS, camera serial numbers, or local filesystem paths inside `SpatialCommitment` (`icc_present` boolean and `exif_orientation_baked` integer `1..=8` only).
   - Visualization PNG exports (`render_spatial_map_png`) encode solely symbolic tile state colors (`RGB(32,160,130)`, `RGB(210,40,120)`, `RGB(230,160,20)`, `RGB(130,130,130)`) with no source pixel leakage.
3. **Ephemeral Signing Key Handling:**
   - Research signing keys in [run_spatial_signing_experiment.py](file:///d:/Project/CRYPTOLENS/experiments/spatial-signing/run_spatial_signing_experiment.py), [build_spatial_adversarial_corpus.py](file:///d:/Project/CRYPTOLENS/experiments/spatial-adversarial/build_spatial_adversarial_corpus.py), and [run_spatial_offline_canary.py](file:///d:/Project/CRYPTOLENS/experiments/native-privacy/run_spatial_offline_canary.py) are generated ephemerally per run and restricted strictly to temporary directories (`tempfile.TemporaryDirectory()`), with **`0` private keys stored in Git** or emitted in JSON evidence reports.

## 3. Instrumentation Limitations

- Loopback canary observation verifies absence of TCP/HTTP requests to the embedded OCSP URI; host-wide packet capture (`Wireshark`/ETW) or OS firewall blocking was not executed in Mission 03 due to non-administrative sandbox constraints.
