# CRYPTOLENS Mission 05: Adversarial Forensics & Watermark Interference Report (`M05-T12`)

**Results File:** [adversarial_forensics_results.json](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/adversarial_forensics_results.json)  
**Benchmark Script:** [run_adversarial_forensics.py](file:///d:/Project/CRYPTOLENS/experiments/forensics-benchmark/run_adversarial_forensics.py)  
**Skill Applied:** `cryptolens-adversarial-testing`

---

## 1. Transformation Robustness Across 20 Families (`pilot_eval` Subset, `n = 8` Base Images)

Evaluated calibrated `TruFor` (`trufor-research-v1`, frozen `calibration` thresholds) and `ElaAnalyzer` across `16` benign degradation/geometric transforms (`n = 8`), `2` targeted localization edge challenges (`small_border_splice_1.5pct` & `flat_texture_overwrite`, `n = 4`), `TrustMark Q` watermarking (`n = 8` matched pairs), and real `C2PA ES256` JUMBF signing (`n = 8` matched pairs):

| Transformation Family | Kind | Mean Calibrated Score (Auth / Manip) | Mean Delta vs Unmodified | Mean ELA p95 | Mean TruFor Reliability | Key Vulnerability / Finding |
|---|---|---|---|---|---|---|
| `png_lossless_resave` | Degradation | `0.2679` / `0.7226` | `0.0000` | `0.1429` | `0.9658` | Exact baseline stability. |
| `exif_orient_6` | Metadata / Geom | `0.2564` / `0.7217` | `-0.0062` | `0.0845` | `0.9666` | `FORENSIC_CANON_V1` orientation canonicalization preserves score stability. |
| `jpeg_q90` / `q70` / `q50` / `q35` | Compression | Auth: `0.243 -> 0.365`<br>Manip: `0.689 -> 0.723` | `-0.029 -> +0.049` | `0.019..0.044` | `0.964 -> 0.943` | Heavy Q35 raises authentic scores (`+0.097` on auth), shrinking decision margin. |
| `double_jpeg_q85_q60` | Double Compress | `0.3049` / `0.7253` | `+0.0198` | `0.0417` | `0.9645` | Mild score drift without collapsing splice detection. |
| `scale_0.5x_up` | Down/Upsample | `0.2749` / `0.5996` | `-0.0580` | `0.0798` | `0.9018` | Resampling attenuates high-frequency Noiseprint++ cues on manipulated assets (`0.723 -> 0.600`). |
| `crop_center_75pct` | Framing Crop | `0.2876` / `0.7499` | `+0.0235` | `0.1548` | `0.9496` | Slight positive drift while retaining spliced interior signal. |
| `gaussian_blur_s1.5` | Blur Smoothing | `0.2679` / `0.5270` | **`-0.0978`** | `0.0643` | **`0.8139`** | **Substantial evasion + uncertainty**: attenuates manipulated scores (`0.723 -> 0.527`) while learned reliability drops (`0.966 -> 0.814`). |
| `gaussian_noise_s10` | Sensor Noise | `0.2345` / `0.6604` | `-0.0478` | **`0.4012`** | `0.9843` | Destroys classical ELA contrast (`0.4012` mean p95 across both auth & manip). |
| `brightness_1.2x` / `contrast_1.25x` / `color_jitter_1.3x` | Photometric | Auth `0.258..0.274`<br>Manip `0.704..0.735` | `-0.014..+0.008` | `0.158..0.161` | `0.960..0.965` | High robustness to global LUT adjustments. |
| **`rotate_5deg`** | Affine Resampling | **`0.8155`** / `0.8226` | **`+0.3238`** | `0.1345` | `0.9173` | **Severe False Positive Vulnerability:** 5-degree bilinear rotation triggers massive global resampling anomaly even on authentic images (`0.268 -> 0.816`!). |
| `screenshot_chain_q82` | Recapture | `0.2739` / `0.7035` | `-0.0066` | `0.0500` | `0.9642` | Clean 0.9x + Q82 recapture keeps relative contrast. |
| `small_border_splice_1.5pct` | Micro Edit | N/A / `0.8214` | `+0.5534` | `0.0357` | `0.9851` | Detected cleanly (`0.8214`) even along border strip where ELA (`0.0357`) barely reacts. |
| `flat_texture_overwrite` | Low Texture | N/A / `0.8164` | `+0.5484` | `0.0857` | `0.9883` | Detected strongly via Noiseprint++ boundary jump. |

---

## 2. Matched Watermark & C2PA Signing Interference Experiment

### 2.1 `TrustMark Q` Imperceptible Watermark Before-vs-After Pairs (`n = 8`)
- **Authentic images (`n = 4`)**:
  - `fsrc_06_chelsea_authentic`: `0.2769 -> 0.2913` (`+0.0145`)
  - `fsrc_07_rocket_authentic`: `0.2290 -> 0.2392` (`+0.0102`)
  - `fsrc_08_ihc_authentic`: `0.2091 -> 0.2117` (`+0.0026`)
  - `fsrc_09_motorcycle_authentic`: `0.3567 -> 0.3484` (`-0.0083`)
  - **Mean Authentic Delta:** **`+0.00475`** (negligible benign residual perturbation; none crossed threshold `0.76`).
- **Manipulated images (`n = 4`)**:
  - `copy_move`: `0.8340 -> 0.8340` (`0.0000`), `splicing`: `0.8339 -> 0.8339` (`0.0000`), `object_insert`: `0.8298 -> 0.8295` (`-0.0003`), `inpaint_telea`: `0.3927 -> 0.3608` (`-0.0319`).
  - **Mean Manipulated Delta:** **`-0.00805`**; `mean_ela_p95_delta`: `+0.00119`.
- **Finding:** `TrustMark Q` residual embedding neither causes false passive forensic alarms on tested authentic covers nor masks obvious splices, while mildly shifting low-amplitude inpainting residuals (`-0.0319`).

### 2.2 `C2PA ES256` PNG Signing Before-vs-After Pairs (`n = 8`)
- Signed using compiled Rust `cryptolens-fixtures.exe sign` with ephemeral ES256 certificates (`PNG` lossless `caBX` JUMBF container insertion):
- **Authentic pixel delta (`n = 4`):** `[0.0, 0.0, 0.0, 0.0]`
- **Manipulated pixel delta (`n = 4`):** `[0.0, 0.0, 0.0, 0.0]`
- **Max absolute calibrated score delta:** **`0.000000`** (JUMBF metadata signing leaves decoded PNG pixel stream bit-identical).
