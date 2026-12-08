# CRYPTOLENS Research Ethics Policy

## 1. Authorized Media & Privacy Minimization
- Evaluation fixtures during Mission 00 and subsequent development use only openly licensed, synthetic, or investigator-created authorized media.
- Personal photographs, unconsented biometric data, and sensitive OSINT case media must not be collected, redistributed, or committed to the repository.
- Evidence reports must redact local filesystem paths, usernames, and unrelated identifying metadata unless explicitly retained in isolated custody logs.

## 2. Dataset & Model Licensing Compliance
- Dataset and pretrained weight licenses (especially non-commercial `CC BY-NC` / EULA-gated datasets such as FaceForensics++ or non-commercial research weights such as TruFor) are audited independently from code licenses.
- Restricted datasets and weights must not be mirrored, redistributed, or bundled into permissively licensed open-source releases.

## 3. Dual-Use & Misuse Prevention
- Adversarial attack simulation (`cryptolens-adversarial-testing`) is restricted to authorized local research fixtures to measure detector robustness, calibration, and abstention—never to optimize evasion against live verification platforms.
- Counter-forensic experiments must be documented transparently to inform defensive robustness rather than facilitating deceptive media forgery.

## 4. Honest Uncertainty Communication
- CRYPTOLENS outputs must never overclaim "100% authentic", "court-admissible proof", or "deepfake-free".
- Missing provenance (`ABSENT_PROVENANCE`) must never be framed as evidence of manipulation, and passive heatmaps must never be presented as deterministic proof.
