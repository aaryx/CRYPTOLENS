# CRYPTOLENS Mission 05: ONNX Numerical Parity & Integrity Report (`M05-T13`)

**Probe Artifact:** [onnx_browser_probe.json](file:///d:/Project/CRYPTOLENS/experiments/onnx-forensics-probe/onnx_browser_probe.json)  
**Lockfile:** [model-lock.json](file:///d:/Project/CRYPTOLENS/models/model-lock.json)  
**Acquisition Script:** [acquire_forensic_models.py](file:///d:/Project/CRYPTOLENS/scripts/acquire_forensic_models.py)

---

## 1. Zero-Pickle SafeTensors-to-ONNX Opset 17 Conversion Summary

All forensic weights were converted from SafeTensors archives (`TruFor-Swift-MLX` & `SAFIRE-Swift-MLX`) inside an isolated CPU PyTorch environment (`.conv_venv`) to self-contained **ONNX Opset 17** artifacts (`external_data_used = false`, single-file protobuf). Runtime inference (`.venv`) runs strictly offline via `onnxruntime` `CPUExecutionProvider`.

| Model ID | Tier | Upstream Commit | File Size (Bytes) | Locked SHA-256 Prefix | PyTorch vs ORT CPU Max Abs Diff |
|---|---|---|---|---|---|
| `trufor-research-v1` | `RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE` | `ae54475df` | `275,707,211` | `ac7f4803fcb3c616...` | `localization_logits`: `1.62e-4`<br>`confidence_logits`: `6.59e-4`<br>`detection_logit`: `1.65e-5`<br>`noiseprint`: `4.30e-4`<br>(dynamic `224x320`: `1.53e-4`) |
| `safire-encoder-v1` | `PERMISSIVE_OPTIONAL_PLUGIN` (`Apache-2.0`/`CC-BY-4.0`) | `ec2af6af8` | `372,244,497` | `d97f6daa018e04ce...` | `image_embeddings`: `1.64e-6` |
| `safire-decoder-v1` | `PERMISSIVE_OPTIONAL_PLUGIN` (`Apache-2.0`/`CC-BY-4.0`) | `ec2af6af8` | `16,483,491` | `8a65d08de901f0f0...` | `low_res_masks`: `6.03e-5` |

---

## 2. Architecture-Specific Export Fidelity Notes

- **SAFIRE High-Pass FFT Decoupling:** Upstream `ImageEncoderViTAdaptor.fft_and_ifft` uses `.cuda()` and `torch.fft.fft2`. CRYPTOLENS extracts the exact 2D FFT high-pass residual in NumPy (`norm="forward"`) into an explicit encoder input tensor `hfp_nchw`, yielding `1.64e-6` max difference against PyTorch CPU while eliminating `DFT` ONNX operator compatibility failures.
- **Zero External Data Sidecars:** Neither TruFor (~276 MB) nor SAFIRE encoder (~372 MB) exceeds the 2 GB ONNX protobuf ceiling, allowing single-file ONNX verification cleanly without `.onnx.data` directory traversal hazards.
- **No Unquantized Quantization Error:** INT8/FP16 quantization was intentionally **not** applied for M05 reference baselines so calibrated probability thresholds reflect unquantized FP32 reference behavior.
