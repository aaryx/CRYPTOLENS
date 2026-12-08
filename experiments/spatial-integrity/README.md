# CRYPTOLENS Spatial Integrity Feasibility Report (`M01-T08`)

- **Script**: [run_spatial_experiments.py](./run_spatial_experiments.py) | **Raw Output**: [spatial_results.json](./spatial_results.json)
- **Canonical Input**: `256x256` RGB8 deterministic synthetic array (`seed=2026`), SHA-256 domain-separated (`CRYPTOLENS:LEAF:v1:` vs `CRYPTOLENS:NODE:v1:`), bound to `(image_id, width, height, row, col)`.

## 1. Tile Size Trade-Offs (256x256 RGB)

| Tile Size (px) | Tile Count | Leaf Hashes Size | Depth | Single-Tile Proof Size | Build Latency (ms) | Verify Latency (ms) | Peak Traced Mem (KiB) |
|---|---|---|---|---|---|---|---|
| `16` | `256` | `8,192 B` | `8` | `264 B` | `0.818` | `1.12` | Recorded in JSON |
| `32` | `64` | `2,048 B` | `6` | `198 B` | `0.347` | `0.40` | Recorded in JSON |
| `64` | `16` | `512 B` | `4` | `132 B` | `0.228` | `0.28` | Recorded in JSON |
| `128` | `4` | `128 B` | `2` | `66 B` | `0.161` | `0.17` | Recorded in JSON |

## 2. Transformation Sensitivity (`ts=64`, 16 tiles)

| Condition | Mode | `root_valid` | Modified Tiles | Observed Diagnosis |
|---|---|---|---|---|
| Clean unmodified | `FULL_LEAVES` | `True` | `0 / 16` | Exact integrity confirmed |
| Local `16x16` pixel XOR edit | `FULL_LEAVES` | `False` | `1 / 16` | Exact single-tile localization |
| Local `16x16` pixel XOR edit | `ROOT_ONLY` | `False` | `None` | `ROOT_ONLY_UNLOCALIZABLE` (mandatory invariant) |
| Benign JPEG `Q=95` re-encode | `FULL_LEAVES` | `False` | `16 / 16` | Zero lossy-compression tolerance (exact crypto vs. perceptual boundary) |
| Center/top-left crop (`224x224`) | `FULL_LEAVES` | `False` | `None` | `DIMENSION_MISMATCH(224x224!=256x256)` |
| Bilinear resize (`192x192`) | `FULL_LEAVES` | `False` | `None` | `DIMENSION_MISMATCH(192x192!=256x256)` |
| 90-degree rotation (`256x256`) | `FULL_LEAVES` | `False` | `16 / 16` | Coordinate/pixel mismatch across all tiles |

## 3. Research & Security Boundaries

- **Non-Novelty**: Spatial Merkle hashing is an established engineering verification primitive (`PhotoProof`, `VerITAS`), not claimed as a standalone CRYPTOLENS research contribution.
- **No False Robustness Claims**: Exact tile hashing has zero tolerance to lossy compression, resizing, cropping, or rotation; transformation-tolerant localization requires either authenticated transformation proofs or separate statistical/watermark layers.
- **No Maliciousness Conflation**: A tile integrity violation indicates byte divergence relative to a reference, not malicious intent (`jpeg_q95` breaks all 16 tiles benignly).
