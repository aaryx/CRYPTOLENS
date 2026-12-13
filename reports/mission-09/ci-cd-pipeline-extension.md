# CI/CD Pipeline Extension Report (`M09-T30`)

## 1. Updated GitHub Actions Workflows
- **[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml):**
  - `rust-and-python` (`ubuntu-latest`, `windows-latest`): Ensures `ffmpeg` availability on Ubuntu (`apt-get` only if absent) so all M09 video decoding/forensics/sampling tests run alongside the core pytest suite and coverage gate.
  - `browser-and-wasm` (`ubuntu-latest`): Runs `tests/test_m09_video_c2pa_and_bmff.py` verifying native CLI vs WASM Node exact parity across `.mp4` fixtures, builds `web/` and asserts inside Chrome `run_browser_suite.mjs` that `videoVerifyOut.c2paValid === true`, `chipCount >= 1`, `externalRequestsCount === 0`, and `hardware_accelerated_verified === false`.
- **[`.github/workflows/fuzz.yml`](../../.github/workflows/fuzz.yml):** Added `fuzz_bmff_parser` to bounded 15-second Linux libFuzzer sweeps across push/PR events.
- **[`.github/workflows/reproducibility.yml`](../../.github/workflows/reproducibility.yml):** Added M09 corpus cluster-disjointness, preregistration hash lock, and `ADR-005` doc link checks.
- **[`.github/workflows/security.yml`](../../.github/workflows/security.yml):** Preserved untouched — secret/boundary checks and unsuppressed `cargo audit` remain active.
