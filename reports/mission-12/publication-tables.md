# CRYPTOLENS — Publication Tables (`M12-T33`)

## Table 1: Matched-Coverage (`n=945`) vs. Full-Cohort (`N=1,020`) MVR

| Method | Matched MVR (`n=945`) | 95% Cluster CI | Full MVR | Own Coverage |
|---|---:|---|---:|---:|
| `passive_forensic_only` | `0.4127` | `[0.4000, 0.4256]` | `0.3833` | `0.9441` |
| `calibrated_statistical_fusion` | `0.3587` | `[0.3404, 0.3788]` | `0.3333` | `0.9186` |
| `c2pa_only` | `0.2984` | `[0.2672, 0.3288]` | `0.2775` | `0.5000` |
| `cryptolens_v1_reconcile` | `0.1958` | `[0.1720, 0.2187]` | `0.1824` | `0.8912` |
| `spatial_only` | `0.1185` | `[0.1070, 0.1295]` | `0.1108` | `0.4725` |
| `watermark_only` | `0.1185` | `[0.1020, 0.1343]` | `0.1108` | `0.7206` |
| `simple_rule_based_fusion` | `0.1185` | `[0.1073, 0.1291]` | `0.1108` | `0.6520` |
| `calibrated_crypto_gated_v2` | `0.1185` | `[0.1074, 0.1290]` | `0.1108` | `0.9441` |
| `cryptolens_v2_nexus_abstain` | `0.0042` | `[0.0010, 0.0085]` | `0.0049` | `0.9265` |

## Table 2: External `CocoGlide` Benchmark (`M12-E2`: 60 Pairs = 120 Total Images)

| Detector | Pairs / Images | Image AUROC | Pixel F1 (@0.5) | Pixel IoU | Clean Img FPR (@0.61) | ECE |
|---|---:|---:|---:|---:|---:|---:|
| Classical ELA+Haar (`Apache-2.0`, 60 pairs / 120 img) | `60p / 120i` | `0.5144` | `0.0014` | `0.0007` | `0.0000` | `0.2901` |
| TruFor Raw (`[RESEARCH-ONLY]`, 60 pairs / 120 img) | `60p / 120i` | `0.7953` | `0.2844` | `0.2209` | `0.0833` | `0.1353` |
| TruFor M06 Calibrated (`[RESEARCH-ONLY]`, 60 pairs / 120 img) | `60p / 120i` | `0.7953` | `0.2844` | `0.2209` | `0.0667` | `0.1229` |
| SAFIRE Binary (`CC-BY-4.0`, Subset: 15 pairs / 30 img) | `15p / 30i` | `0.5156` | `0.3609` | `0.2451` | `0.6667` | `0.2185` |
| TruFor on Matched Subset (15 pairs / 30 img) | `15p / 30i` | `0.7289` | `0.3279` | `0.2581` | `0.1333` | `0.1457` |
