# CRYPTOLENS Security Assumptions & Residual Risks

## 1. Explicit Trust Assumptions

1. **Host OS & Browser Integrity**: The local user's OS kernel, browser binary, and hardware execution environment are assumed uncompromised during verification.
2. **Capture-Time & CA Integrity**: Cryptographic provenance trust assumes capture hardware/software private keys and trusted CAs in the C2PA trust list have not been silently compromised (or compromises are published via updated trust lists/CRLs).
3. **Cryptographic Primitive Hardness**: Collision resistance of SHA-256/BLAKE3 and EUF-CMA security of Ed25519/ECDSA P-256/RSA-PSS are assumed under standard cryptographic assumptions.
4. **Statistical Detector Limits**: Passive computer-vision models and watermarks are assumed to be fallible statistical indicators subject to distribution shift and adaptive adversaries (`Saberi2023RobustnessLimits`).

## 2. Explicitly Out-of-Scope Scenarios

- Proving semantic/real-world truthfulness of staged scenes, satirical captions, or contextually misleading authentic photographs.
- Defending against a compromised local OS kernel or malicious browser extensions with universal debugging privileges.
- Detecting manipulations in media formats outside bounded supported parsers (unrecognized proprietary RAW containers).
- Guaranteeing legal admissibility or forensic chain-of-custody certification under any jurisdiction.

## 3. Residual Risks Carried Forward

1. **Offline Revocation Window**: In strict offline privacy mode, certificates revoked after the user's last trust-list/CRL sync remain indistinguishable from valid certificates (`REVOCATION_UNCHECKED_OFFLINE`).
2. **Adaptive Counter-Forensics**: Strong diffusion laundering or re-encoding can simultaneously strip C2PA manifests, erase watermarks, and suppress passive pixel traces (`ABSENT_PROVENANCE` + `INDETERMINATE`).
3. **Licensed Passive Model Availability**: Permissive OSS core builds cannot ship non-commercial research weights (e.g., TruFor), requiring either permissive-licensed replacements or explicit user-accepted research-only plugins.
