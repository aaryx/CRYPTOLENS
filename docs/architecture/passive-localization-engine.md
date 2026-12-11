# Passive Tamper Localization Architecture (`M05-T06`, `M05-T08`, `M05-T09`)

## 1. Subsystem Boundaries

```
encoded_bytes ──▶ canonicalize_for_forensics (FORENSIC_CANON_V1, bounded limits)
                      │
                      ├──▶ Classical Baselines (OSS_CORE_CLASSICAL):
                      │       ElaAnalyzer, NoiseResidualAnalyzer,
                      │       JpegBlockAnalyzer, LocalFrequencyAnalyzer, CopyMoveOrbAnalyzer
                      │
                      ├──▶ Permissive Learned Model (PERMISSIVE_OPTIONAL_PLUGIN):
                      │       SAFIRE ViT-B-Adaptor (Apache-2.0 / CC-BY-4.0, zero-pickle ONNX)
                      │
                      └──▶ Research-Only Comparison Model (RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE):
                              TruFor CMX + Noiseprint++ (GRIP-UNINA Nonprofit Only, zero-pickle ONNX)
                                   │
                                   ▼
                      Calibration & Reliability Gate (calibration.py / reliability.py)
                                   │
                                   ▼
                      Localization Engine & Schema Output (localization.py / reporting.py)
                        ├── schemas/forensic-localization.v1.schema.json
                        ├── Discrete state-coded PNG overlay (no green "AUTHENTIC")
                        └── Typed EvidenceRecord (EvidenceClass.PASSIVE_FORENSIC_PREDICTION)
```

## 2. Supply-Chain and License Isolation

1. **Runtime Inference Engine**: Uses `onnxruntime` strictly offline over SHA-256-locked `.onnx` artifacts listed in `models/model-lock.json`.
2. **Zero Pickle Runtime Policy (`CWE-502`)**: Neither runtime `.venv` nor conversion `.conv_venv` calls `torch.load` on checkpoints. Both weights sources (`TruFor-Swift-MLX`, `SAFIRE-Swift-MLX`) are distributed in pure `SafeTensors`, verified by SHA-256 prior to PyTorch loading in isolated `.conv_venv`, and exported to self-contained Opset 17 `.onnx` (`external_data_used = false`).
3. **Commercial Core Protection**: `OfflineForensicOnnxBackend` refuses to load `distribution_tier == "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE"` unless the caller explicitly sets `allow_research_models=True`.

## 3. Coordinate Integrity

All anomaly maps, reliability maps, bounding boxes, and overlays share one viewer-oriented coordinate frame (`oriented_shape`), with explicit tracking of `exif_orientation` (`1..8`), `native_output_shape`, and `upsampled_for_alignment`. Padding added for neural backbone divisibility (`direct_multiple_pad`) or fixed square inputs (`aspect_letterbox`) is cropped before resampling back to `oriented_shape`.
