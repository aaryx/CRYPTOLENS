# Mission 09 Video Benchmark Corpus Governance (`M09-T24`)

**Manifest:** [`datasets/mission-09/video-corpus-manifest.json`](../../datasets/mission-09/video-corpus-manifest.json)  
**Generator Script:** [`scripts/build_m09_video_corpus.py`](../../scripts/build_m09_video_corpus.py)  
**Raw Storage:** Gitignored `data/raw/m09_video_corpus/` (`240` MP4 files excluded from Git)  

## 1. Source-Disjoint Split Architecture
- **`dev` Split (`6` Clusters × `8` Variants = `48` Clips):** Procedural synthetic camera-panning textures (`dev_proc_01`–`dev_proc_06`) paired with foreign splice `skimage.data.colorwheel()`. Used strictly to diagnose bugs (caught missing `key_cert_sign=True` in test CA script and cut-pair bridging gap in `temporal_forensics.py`) **before** evaluating confirmatory clusters.
- **`confirmatory` Split (`16` Clusters × `12` Variants = `192` Clips):** Distinct deduplicated natural/photographic/scientific `skimage.data` camera-panning clusters (`astronaut`, `brick`, `camera`, `cat`, `cell`, `clock`, `coffee`, `coins`, `grass`, `gravel`, `horse`, `hubble_deep_field`, `immunohistochemistry`, `moon`, `retina`, `rocket`; `chelsea` deduplicated vs `cat`) paired with foreign `skimage.data.page()` splice. Zero source cluster or SHA-256 overlap with `dev`.

## 2. License & Privacy Hygiene
- Every confirmatory asset carries explicit CC0 / BSD-3-Clause / Public Domain provenance documented per item in `video-corpus-manifest.json`.
- Zero raw personal videos, zero unconsented identifiable human surveillance footage, and **zero private signing keys** exist in tracked files (`corpus_test_ca.crt` contains only the public X.509 CA certificate).
