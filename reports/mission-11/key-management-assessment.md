# Mission 11 BASTION — Key Management & Credential Hygiene Assessment (`M11-T14`)

## 1. Native CLI Creator Key Lifecycle (`crates/cryptolens-engine/src/creator.rs`)

- **Memory Hygiene:** Raw PEM passphrases (`Zeroizing<String>`) and decrypted PKCS#8 private key material (`key_pem: Zeroizing<String>`) are wrapped in `zeroize::Zeroizing` and dropped immediately after signing; `Debug` implementation prints `[REDACTED]`.
- **PEM & SPKI Structural Validation:** Enforces size caps (`512 KiB` cert chain, `256 KiB` key), isolates leaf certificate DER via `pkcs8::Document::from_pem`, verifies encrypted PKCS#8 decryption or unencrypted PKCS#8/SEC1 parsing (`pkcs8::SecretDocument::from_pem`), and rejects mismatched ECDSA P-256 private-key-to-leaf-certificate SPKI pairs before invoking `c2pa-rs`.
- **Passphrase Acquisition:** `--passphrase-env <VAR>` reads credentials without CLI command-line echo. **Disclosed Risk:** Environment variables can be visible to same-UID diagnostic dumps or child processes if not cleared; future hardware token / OS keystore integration remains recommended prior to any enterprise production release.

## 2. Browser Non-Exportable Report Attestation Keys (`web/src/main.ts`)

- Browser bundle attestation uses `crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])` — **non-extractable WebCrypto private keys** stored in volatile page memory only (zero `localStorage` / `IndexedDB` private key persistence, zero export of raw private key material).
- Scope is explicitly pinned to `trust_scope: "REPORT_INTEGRITY_ONLY"`; it never claims C2PA publisher identity or X.509 accreditation.
