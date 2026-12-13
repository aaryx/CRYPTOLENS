# Preregistration & Dev-to-Confirmatory Isolation Audit (`M09-T22`)

**Locked Protocol:** [`research/methodology/preregistered-video-protocol.json`](../../research/methodology/preregistered-video-protocol.json)  
**Verified SHA-256:** `sha256:14c20ca299501f38118f12696dacb6f1fd20eb660510491dc6d1dbc5b3844e7e`  

## 1. Chronological Audit Trail
1. **Disjoint Corpus Creation:** Built `N = 6` procedural `dev` clusters (`48` clips) strictly separate from `N = 16` natural/scientific `skimage.data` `confirmatory` clusters (`192` clips).
2. **Pre-Confirmatory `dev` Sanity Check (`48` clips):**
   - Initial `dev` run surfaced two implementation bugs *before* touching any confirmatory data: (a) `corpus_test_ca.crt` generator had `key_cert_sign=False` from positional `KeyUsage` arguments, and (b) `temporal_forensics.py` left paired entry/exit splice cuts separated by `250–950 ms` disconnected (`tIoU = 0.172`).
   - Remediated both bugs cleanly and re-verified `dev` (`CHRONOS` MVR `0.000`, `scene_aware` tIoU `0.61666`, `VCF-01` `1.0000`).
3. **Single Confirmatory Execution & Sealing:** Locked `preregistered-video-protocol.json` SHA-256 hash inside `experiments/mission-09/results/sealed_confirmatory_video_predictions_v1.lock.json` (`predictions_sha256: sha256:df585d826fa1b62b040b0600f4b5c779d0d3043d663c9c4cd0442cc41daf8a54`). Zero confirmatory threshold modifications were permitted or applied afterward.
