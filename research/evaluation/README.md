# CRYPTOLENS Canonical Research Evaluation Ledger (`research/evaluation/`)

Contains immutable, verified statistical & experimental JSON artifacts directly referenced by `research/paper/main.tex` and `research/figures/`:

- `hypothesis_results.json` — Mission 07 confirmatory 9-comparator evaluation (`N = 170` natural + `N = 20` procedural clusters, Holm–Bonferroni family `m = 5`).
- `confirmatory_ablation_results.json` — Mission 07 7-component ablation attribution.
- `confirmatory_video_benchmark_summary.json` — Mission 09 static-seed short-video benchmark (`N = 16` clusters, `192` clips).
- `m12_sealed_reanalysis.json` — Mission 12 exact same-item matched-coverage (`n = 945`) MVR re-analysis + complete error/abstention taxonomy.
- `e1_c2pa_interop_results.json` — Mission 12 interoperability across all `40` official `contentauth/c2pa-rs/sdk/tests/fixtures`.
- `e2_cocoglide_results.json` — Mission 12 external `nebula/CocoGlide` diffusion-inpainting benchmark (`120` images + masks across `TruFor [R-O]`, `Classical`, and `SAFIRE` subset).
- `e3_moving_video_results.json` — Mission 12 genuine moving `Wikimedia CC0` H.264 MP4 evaluation (`12` clusters, `72` clips).
- `e4_watermark_resilience_results.json` — Mission 12 multi-image `TrustMark Q` (`N = 30` × `7` regimes + `30` negative controls).
- `m12_e2e_perf_and_privacy.json` — Mission 12 native CLI & Python CPU cold/warm latencies, Win32 `K32GetProcessMemoryInfo` RSS, and offline zero-egress audit.
