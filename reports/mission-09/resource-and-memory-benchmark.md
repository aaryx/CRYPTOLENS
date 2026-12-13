# Video Runtime, Latency & OS Peak Working Set Benchmark (`M09-T26`)

**Source Artifact:** [`experiments/mission-09/results/resource_benchmark_summary.json`](../../experiments/mission-09/results/resource_benchmark_summary.json)  
**Runner:** [`experiments/mission-09/runners/run_m09_resource_benchmark.py`](../../experiments/mission-09/runners/run_m09_resource_benchmark.py)  
**Measurement Method:** Fresh isolated child process per `(resolution, duration)` condition measuring `analyze_video_local(sampling_strategy="scene_aware", sampling_budget=12)` end-to-end wall time and true native OS `Win32 GetProcessMemoryInfo` Peak Working Set (`MiB`).

---

## 1. Resolution × Duration Matrix (`12` Decoded Frames Budget / Clip)
| Resolution | Dimensions | Duration (`s`) | Frames Scanned | MP4 Bytes | E2E Latency (`ms`) | OS Peak Working Set (`MiB`) |
|---|---|---:|---:|---:|---:|---:|
| `480p` | `854×480` | `5` | `75` | `1,358,478` | `2,149.19` | **`131.230`** |
| `480p` | `854×480` | `10` | `150` | `2,721,006` | `2,387.29` | **`132.797`** |
| `480p` | `854×480` | `30` | `450` | `8,187,066` | `3,428.34` | **`137.770`** |
| `720p` | `1280×720` | `5` | `75` | `3,054,085` | `5,294.72` | **`196.020`** |
| `720p` | `1280×720` | `10` | `150` | `6,221,448` | `4,865.78` | **`198.922`** |
| `720p` | `1280×720` | `30` | `450` | `18,792,389` | `6,493.27` | **`211.004`** |
| `1080p` | `1920×1080` | `5` | `75` | `5,969,131` | `10,561.11` | **`338.062`** |
| `1080p` | `1920×1080` | `10` | `150` | `12,111,860` | `11,540.76` | **`343.211`** |
| `1080p` | `1920×1080` | `30` | `450` | `36,488,778` | `16,047.78` | **`366.535`** |

## 2. Bounded Memory Scaling & Cooperative Cancellation
- Increasing clip duration `6×` from `5s` (`75` frames) to `30s` (`450` frames) raised Peak Working Set by only **`+6.54 MiB` at `480p`**, **`+14.98 MiB` at `720p`**, and **`+28.47 MiB` at `1080p`** because streaming decode drops unrequested frames and explicitly releases buffers (`DecodedFrame.release()`).
- **Cooperative Cancellation Latency (`1080p 30s`):** Aborting after frame `1` terminated the decode stream cleanly in **`108.95 ms`**.
- **HeadlessChrome `158` WebCodecs + WASM Latency (`sample_signed_research_160x120.mp4`):** `0.48 ms` BMFF inspect, `9.94 ms` C2PA BMFF verify, `5.96 ms` `6`-frame WebCodecs decode, `1.39 ms` reconciliation.

![RQ4 Latency & Peak RAM](../../experiments/mission-09/plots/rq4_resolution_latency_ram.png)
