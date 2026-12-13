# Benchmark Reproducibility & Line-Ending Governance Report (`M09-T02`, `M09-T24`)

## 1. Line-Ending Determinism Without Historical Rewrites
- Added root [`.gitattributes`](../../.gitattributes) enforcing LF (`eol=lf`) strictly on code and Mission 09+ reproducible text/JSON/report files (`crates/**`, `src/**`, `tests/**`, `scripts/**`, `schemas/**`, `research/**`, `web/**`, `experiments/mission-09/**`, `reports/mission-09/**`).
- Preserved Mission 07 immutable evidence files (`frozen_calibration_m06_v2.json`, `sealed_predictions_v1.jsonl`, `frozen_benchmark_protocol.json`) byte-identical with zero git diff.

## 2. Automated CI Reproducibility Verification
Updated [`.github/workflows/reproducibility.yml`](../../.github/workflows/reproducibility.yml) (`fixtures-and-docs` job) to verify on every push:
1. `datasets/mission-09/video-corpus-manifest.json` (`dev_clusters` $\cap$ `confirmatory_clusters` $= \emptyset$, `48` dev, `192` confirmatory).
2. `research/methodology/preregistered-video-protocol.json` SHA-256 matches `experiments/mission-09/results/sealed_confirmatory_video_predictions_v1.lock.json`.
3. `experiments/video-fixtures/` public fixtures exist cleanly without any private keys.
4. Relative Markdown links across root docs and `docs/architecture/ADR-005-chronos-video-temporal-engine.md` resolve on disk.
