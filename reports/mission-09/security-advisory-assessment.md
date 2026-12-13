# Mission 09 (`CHRONOS`) Security Advisory Reassessment (`M09-T02`)

**Date:** 2026-12-13  
**Policy:** Unsuppressed `cargo audit` (`deny.toml` keeps `ignore = []`).

| Advisory ID | Crate & Locked Version | Impact in Video Pipeline (`M09`) | Mitigation & Disposition |
|---|---|---|---|
| `RUSTSEC-2023-0071` | `rsa 0.9.10` (`c2pa_raw_crypto 0.3.0 <- c2pa 0.92.5`) | Test video signer enforces `SigningAlg::Es256`; no RSA private keys or decryption exposed. Untrusted MP4 manifests signed with RSA invoke public-key verification only. | **Unsuppressed** (`cargo audit` exit `1`); continues to block production cryptographic release claims until upstream `c2pa_raw_crypto` updates `rsa >= 0.10`. |
| `RUSTSEC-2026-0543` | `chrono 0.4.45` (`c2pa`, `rasn`) | Timestamp parsing inside `c2pa`; no exploit reported. | **Unsuppressed warning** (`No fixed upgrade is available!`). |
| `RUSTSEC-2024-0370` | `proc-macro-error 1.0.4` (`static-regular-grammar <- c2pa`) | Compile-time macro only; absent from runtime/WASM binaries. | **Unsuppressed warning**. |
| External Codec Binaries (`M09-T05`) | System `ffmpeg 9.0.2` (`--enable-gpl --enable-version3`) | External GPLv3 codec suite cannot be redistributed inside Apache-2.0 bundles. | Invoked strictly as optional external process; Apache-2.0 repository ships zero GPL codec binaries. |
