# CRYPTOLENS — Mission 09 (`CHRONOS`) Execution Plan

**Mission Code:** `Mission 09: CHRONOS`  
**Theme:** Local Video Provenance, Temporal Integrity and Spatiotemporal Tamper Localization  
**Baseline Commit:** [`51ed9562a895ce4af5c12ddd9d501b3dcd7ed672`](https://github.com/aaryx/CRYPTOLENS/commit/51ed9562a895ce4af5c12ddd9d501b3dcd7ed672) (`HEAD == origin/main`)  
**Installed Video Skill Used Directly:** `cryptolens-video-forensics` (`.agents/skills/cryptolens-video-forensics/SKILL.md` — no duplicate skill invented)

---

## Phase Map (`M09-T01`–`M09-T33`)

| Phase | Tasks | Core Engineering Deliverables | Verification Gate |
|---|---|---|---|
| **A. Governance & Baseline** | `M09-T01`–`M09-T02` | Verify baseline (`586` Py + `223` Rust), add `.gitattributes` for LF-deterministic future artifacts preserving M07 SHA-256 history, document RustSec & HW WebGPU constraints | `git status` clean of unintended M07 rewrites; fresh test/audit pass |
| **B. Video Parser & Decoder** | `M09-T03`–`M09-T05` | `crates/cryptolens-video` support contract + bounded pure-Rust BMFF parser (`ftyp..moof`, rotation/VFR/`encv` bounds) + bounded Python `OpenCV`/`ffprobe`/`ffmpeg` zero-shell abstraction | Malformed/overflow/encrypted/fragmented rejection tests |
| **C. Video C2PA & Temporal Commit** | `M09-T06`–`M09-T08` | `MediaFormat::Mp4` C2PA `c2pa.hash.bmff*` verification + ephemeral test-key MP4 signing + CLI subcommands + experimental `cryptolens.temporal.merkle.v1` frame sequence proof | Valid/unsigned/tampered/stripped/untrusted MP4 tests + temporal tamper tests |
| **D–E. Frame Sampling & Temporal Forensics** | `M09-T09`–`M09-T13` | Streaming bounded decoder, 4 sampling modes (`uniform`, `keyframe`, `scene_aware`, `dense_bounded`), explicit `UNKNOWN_UNSAMPLED` intervals, exact/perceptual duplicate & PTS checks, visual consistency & segment IoU aggregation | Leak-free cancel tests, VFR/rotation tests, benign vs malicious screening |
| **F–H. Spatiotemporal, Watermark & Fusion** | `M09-T14`–`M09-T19` | Classical/opt-in passive frame overlay alignment, `<50 MB` permissive model literature/license audit, cross-frame stability, `TrustMark Q` video encoding robustness, `video-verification-report.v1` schema & qualitative fusion engine | Cross-frame watermark BER logs, qualitative uncertainty invariants |
| **I. Browser Video Lab** | `M09-T20`–`M09-T21` | `wasm-c2pa-probe` BMFF + MP4 C2PA WASM endpoints, WebCodecs `VideoDecoder` worker queue/backpressure/disposal, interactive clickable audit timeline + overlay sync + JSON export | Chrome headless Playwright zero-network tests + native/WASM parity |
| **J–K. Corpus, Benchmark, Fuzz & Mutants** | `M09-T22`–`M09-T29` | Source-disjoint natural/controlled short-video corpus (`dev` vs `confirmatory`), preregistered RQ1–RQ4 protocol, sealed confirmatory analysis, `5s/10s/30s` `480p/720p/1080p` OS memory/latency bench, `fuzz_bmff_parser` libFuzzer target, `10+` targeted M09 mutants | Source-clustered statistics + `100%` mutant kill + fuzz run |
| **L. CI, Docs & GitHub Publication** | `M09-T30`–`M09-T33` | Updated `ci.yml`, `fuzz.yml`, `README.md` (`8` video Mermaid diagrams), `CHANGELOG.md`, `ADR-005`, `30` `reports/mission-09/` reports, logical commits, push as `aaryx`, verify remote workflows | Remote CI, Fuzz, Reproducibility & Security audit logs verified |
