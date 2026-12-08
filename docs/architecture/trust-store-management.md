# CRYPTOLENS Trust-Store Update & Separation Protocol (`M02-T06`)

To preserve zero network egress during media analysis (`Rule 11`), trust-store management is strictly decoupled from verification execution:

1. **Separate Acquisition Step:** Trust-anchor PEM bundles (and pre-fetched CRL/trust-list snapshots, if enabled in user workflows) are refreshed via an explicit, offline-auditable synchronization step *outside* `cryptolens-provenance` verification calls.
2. **No Implicit System Store Fallback:** `verify_c2pa_asset_bytes` loads only caller-provided `trust_anchors_pem` (`trust.user_anchors` / `trust.trust_anchors` with explicit EKU OIDs); it never reads Windows CertStore / OS root stores silently unless explicitly supplied by the user as a versioned bundle.
3. **Digest Pinning & Staleness Window:** Each frozen bundle carries an issuance epoch (`trust_list_issued_epoch`), allowed EKU OIDs, and `policy_digest_sha256`. When `now_epoch - trust_list_issued_epoch > max_trust_list_age_days * 86400`, offline verification flags `trust_list_stale = true` and downgrades trust to `UNKNOWN` (`UNTRUSTED_SIGNER`).
4. **Test-Anchor Segregation:** Research `*.test` CA PEMs live strictly in memory inside test/fixture generators (`cryptolens-fixtures`) and are never mixed into `EXPLICIT_USER_TRUST` or `STANDARD_ALIGNED` store manifests.
