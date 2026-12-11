# CRYPTOLENS Mission 05: Forensic Latency, Throughput & Resource Report (`M05-T13`)

**Hardware Platform:** AMD Ryzen 5 5600H (12 logical threads), ~8 GB System RAM, NVIDIA RTX 3050 Laptop GPU (4 GB VRAM; benchmarked strictly on `CPUExecutionProvider` for deterministic parity)  
**Measurement Sources:** [onnx_browser_probe.json](file:///d:/Project/CRYPTOLENS/experiments/onnx-forensics-probe/onnx_browser_probe.json) and OS process monitoring during [run_forensics_benchmark.py](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/run_forensics_benchmark.py)

---

## 1. Latency Measurements (`384 x 512` Diagnostic Capture, `CPUExecutionProvider`, 4 Intra-Op Threads)

| Model / Stage | Cold Init + 1st Infer (ms) | Warm Runs (ms) | Warm Median (ms) | Practical Implication |
|---|---|---|---|---|
| `trufor-research-v1` (SegFormer-B2 + Noiseprint++) | `9,830.24 ms` (`9.83s`) | `5,820.68`, `5,460.89`, `5,915.36` | **`5,820.68 ms` (`5.82s`)** | Interactive local CLI/research batching is practical (`~1.5–5.8s` depending on image resolution). |
| `safire-encoder-v1` + `safire-decoder-v1` (`grid_side=6`, 36 prompts, `1024x1024` input) | `36,955.70 ms` (`36.96s`) | `73,953.12 ms` (`73.95s`, under thermal/memory pressure) | `~18.9s`–`74.0s` depending on background load | Measured `18.94s` during isolated benchmark calibration warmup; global self-attention over `4096` patches at `1024x1024` is CPU-bound. |
| All 5 Classical Baselines Combined | `< 200 ms` per image | `< 150 ms` per image | `< 150 ms` | Zero heavyweight ML runtime footprint. |

---

## 2. Memory Footprint Disclosures

- In `run_forensic_onnx_and_browser_probe.py`, the direct `ctypes.windll.psapi` query returned `null`, which is reported transparently rather than estimated.
- During the full 100-asset `run_forensics_benchmark.py` execution holding **both** TruFor (`275.7 MB`) and SAFIRE (`388.7 MB` ONNX) ORT sessions live simultaneously (`task-2793`), Windows `Get-Process` recorded **`WorkingSet64 = 1,190,670,336` bytes (`~1,135.5 MiB`)**, fitting safely inside the 8 GB RAM host ceiling without crashing.
- Unloading one ORT session cleanly before loading another reduces peak working set substantially when memory is tighter (`<= 600 MiB` single model).
