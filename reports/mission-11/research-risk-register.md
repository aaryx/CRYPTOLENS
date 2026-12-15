# Mission 11 BASTION — Updated Research & Security Risk Register

| Risk ID | Subsystem | Status | Severity | Summary & Evidence |
|---|---|---|---|---|
| **RR-M11-01** | `c2pa` -> `rsa 0.9.10` (`RUSTSEC-2023-0071`) | **OPEN (Unsuppressed Upstream)** | Medium | Transitive Marvin Attack timing exposure in upstream `c2pa 0.92.5`; CRYPTOLENS uses ES256 for signing and has no upstream patched `rsa 0.9.x` available. |
| **RR-M11-02** | `chrono 0.4.45` / `proc-macro-error 1.0.4` | **OPEN (Unmaintained Notices)** | Low / Info | `RUSTSEC-2026-0543` (`chrono`) and `RUSTSEC-2024-0370` (`proc-macro-error`, compile-time only) remain transparently tracked in CI. |
| **RR-M11-03** | Hardware WebGPU Verification | **OPEN (`BLOCKED / NOT_VERIFIED`)** | Medium | Headless Chromium exposes `null` or software `Microsoft WARP` only; discrete GPU shaders remain unverified (`WARP`/`SwiftShader` rejected). |
| **RR-M11-04** | Creator `--passphrase-env` Exposure | **MITIGATED (Env Risk Remains)** | Low | Secret is zeroized in Rust `Zeroizing<String>` and kept off argv, yet environment variables remain observable by same-UID dumps. |
| **RR-M11-05** | macOS Full Browser/Python Matrix | **PARTIALLY MITIGATED** | Low | `macos-build-smoke` added to GitHub Actions CI for Rust engine & CLI; browser MV3 E2E / Python FFmpeg paths on macOS remain outside smoke scope. |
| **RR-M07-03 / M09-T15** | Passive Forensic Domain Shift & Permissive `<50 MB` Weights | **OPEN (Research Scope)** | Research | Preserved verbatim (`TruFor` `80%` procedural FPR; zero `<50 MB` permissive video/image localizer found). |
