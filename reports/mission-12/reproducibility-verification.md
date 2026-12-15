# M12-T31: End-to-End Reproducibility Verification (`ATLAS`)

- **Task ID**: `M12-T31`
- **Status**: `COMPLETED` (`[VERIFIED]`)
- **Primary Skills**: `cryptolens-reproducibility`, `verification-before-completion`, `cryptolens-research-integrity`
- **Artifacts**:
  - [reproduce_mission12_clean.py](file:///d:/Project/CRYPTOLENS/scripts/reproduce_mission12_clean.py)
  - [CHECKSUMS.sha256](file:///d:/Project/CRYPTOLENS/research/artifact/CHECKSUMS.sha256) (`76` SHA-256 entries)
  - [research/artifact/README.md](file:///d:/Project/CRYPTOLENS/research/artifact/README.md)
  - [research/evaluation/README.md](file:///d:/Project/CRYPTOLENS/research/evaluation/README.md)

## 1. Distinction Among Three Reproducibility Tiers

1. **Source & Structural Reproducibility (`[VERIFIED]`):** Fresh clone/checkout validates all `16` JSON Draft 2020-12 schemas, builds the offline Rust workspace (`cryptolens` CLI + WASM bindings) cleanly from locked `Cargo.lock`, compiles both LaTeX manuscripts (`main.pdf`, `supplementary-material.pdf`) with pinned `Tectonic 0.17.0`, and reproduces deterministic Mission 07 sealed-prediction tables & CIs bit-for-bit in an isolated temporary directory.
2. **Scientific Statistical Reproducibility (`[VERIFIED]`):** Running `reproduce_mission12_clean.py --mode full` re-computes `m12_sealed_reanalysis.json` (`n=945` matched MVR `0.004233` vs `0.118519`, Holm family tests, error taxonomy) inside a clean temporary workspace (`cryptolens_m12_repro_*`), matching the frozen workspace records. External tracks (`E1`–`E4`) depend on external non-Git media (`data/raw/`) reproducibly referenced by SHA-256 manifests (`datasets/mission-12/external-benchmark-manifest.json`).
3. **Cross-Architecture Bit-for-Bit Binary Identity (`[NOT CLAIMED]`):** Windows `msvc` binaries, CPU ONNX FP32 convolutions, and `Tectonic` font caches are platform-specific; CRYPTOLENS verifies cross-language *semantic* parity (`71/71` Rust/Python v2 differential tests) and byte-exact canonical SHA-256 serialization of evidence JSONs rather than identical cross-OS executable bytes.

## 2. Clean-Environment Verification Execution Evidence

- **Command**: `.\.venv\Scripts\python.exe scripts\reproduce_mission12_clean.py --mode full`
- **Output (`exit = 0`)**:
  - `schemas_verified`: `16`
  - `m07_sealed_lock_verified`: `true`
  - `m09_protocol_sha_verified`: `true`
  - `reanalysis_reproduced`: `true`
  - `status`: `"PASS"`
- **Checksum Manifest**: `.\.venv\Scripts\python.exe scripts\export_m12_checksums.py` wrote **`76`** deterministic SHA-256 digests across `research/paper`, `research/evaluation`, `research/methodology`, `research/figures`, `schemas`, and `datasets/mission-{07,08,09,12}` into [CHECKSUMS.sha256](file:///d:/Project/CRYPTOLENS/research/artifact/CHECKSUMS.sha256).
