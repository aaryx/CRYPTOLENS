# CRYPTOLENS Synthetic Pilot Dataset Card (`M01-T10`)

- **Dataset Name**: `cryptolens-synthetic-pilot-v1` (`datasets/pilot/manifest.json`)
- **Size**: `48` derived assets (`6` independent synthetic sources `src_00`..`src_05` x `8` controlled variants each) + `18` binary pixel ground-truth masks (`256x256` L-mode PNG, `255` = manipulated, `0` = untouched).
- **License**: `CC0-1.0` (100% investigator-generated procedural imagery; zero external personal/copyrighted media).
- **Split Hygiene**: Grouped strictly by `source_id`: `pilot_dev` (`src_00`..`src_03`, `32` assets) vs. `pilot_eval` (`src_04`..`src_05`, `16` assets), verified zero `source_id` and zero `sha256` overlap.
- **Explicit Synthetic Scope Limitation**: This corpus tests pipeline plumbing, C2PA signing/stripping semantics, mask indexing, and split hygiene **only**. It MUST NOT be used to report real-world camera sensor noise, ISP false-positive rates, or production detector generalization (`Rule 19`).
