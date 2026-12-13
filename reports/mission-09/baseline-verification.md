# Mission 09 (`CHRONOS`) Baseline Verification Report (`M09-T01`, `M09-T02`)

**Date:** 2026-12-13  
**Verified Base Commit:** [`51ed9562a895ce4af5c12ddd9d501b3dcd7ed672`](https://github.com/aaryx/CRYPTOLENS/commit/51ed9562a895ce4af5c12ddd9d501b3dcd7ed672) (`HEAD == origin/main`)  
**Authenticated GitHub Account:** `aaryx`

---

## 1. Inherited Baseline & Remote CI Confirmation

- **Mission 08 Final Tip CI (`49092261276`):** `Build & Test (ubuntu-latest)` (`success`), `Build & Test (windows-latest)` (`success`), `Linux Rust Coverage (llvm-cov)` (`success`), `WASM Build, Parity & Browser Security (Ubuntu)` (`success`).
- **Mission 08 Fuzz & Reproducibility (`6eae2fe`):** `Fuzz` (`49091169003`: `success`), `Reproducibility` (`49091169032`: `success`), `Reproducibility` on `51ed956` (`49092261268`: `success`).
- **Security Workflow (`49091169028` / `49092261207`):** Secret/boundary audit, `cargo deny`, and SPDX SBOM `success`; `cargo audit` transparently failing on upstream `RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, and `RUSTSEC-2024-0370`.

## 2. Host Toolchain & Video Runtime Audit

| Component | Observed Status / Version | Licensing & Security Notes |
|---|---|---|
| Rust Toolchain (`rustc`, `cargo`, `wasm-pack`) | `rustc 1.100.1`, `wasm-pack 0.15.1`, `c2pa = 0.92.5` (`rust_native_crypto`) | Verified native `video/mp4` signing/reading with `c2pa.hash.bmff.v3` (`assertion.bmffHash.match` / `.mismatch`) |
| `ffmpeg` / `ffprobe` | `9.0.2-full_build-www.gyan.dev` (`--enable-gpl --enable-version3`) | **External runtime only (`GPLv3`); never bundled or redistributed** |
| Python Video Stack (`.venv`, Python `3.14.3`) | `c2pa 0.39.1`, `cv2 5.1.0`, `scipy 1.18.1`, `onnxruntime 1.32.0`, `PIL 13.0.0`, `skimage 0.26.0` (`av` not installed) | Uses `cv2` + bounded subprocess `ffprobe`/`ffmpeg` with `shell=False` and `-protocol_whitelist file,pipe` |
| Installed Video Skill | `.agents/skills/cryptolens-video-forensics/SKILL.md` (`v1.0.0`, `MIT`) | Reused directly; no duplicate skill required |
| CRLF/LF Preservation (`M09-T02`) | Added [.gitattributes](../../.gitattributes) scoped cleanly to source code & M09+ artifacts | Zero modification to preserved M07 `frozen_calibration_m06_v2.json` or `sealed_predictions_v1.jsonl` |
| Hardware WebGPU (`M08`) | `BLOCKED / NOT_VERIFIED` | Inherited; Chrome `158` exposed `null` / `Microsoft WARP` (`arch="warp"`); no fake GPU claimed |
