# CRYPTOLENS — MISSION 05 HANDOFF BRIEF
## Calibrated Passive Forensics, Pixel Tamper Localization & Preregistered Hybrid Empirical Evaluation

**Prepared at Closure of:** Mission 04 (`SIGNUM`)  
**Target Phase:** Phase 5 (`M05`)  
**Authorized Workspace:** `D:\Project\CRYPTOLENS` (preserve `D:\Project\Skills`, existing M00–M04 evidence/reports, and `models/model-lock.json`)

---

## 1. Mission 05 Mandate & Boundaries

Mission 05 completes the analytical triangle of CRYPTOLENS by integrating **calibrated passive manipulation detection and pixel-level tamper localization** with the verified Mission 02 (`C2PA` + PKI), Mission 03 (`Spatial Merkle`), and Mission 04 (`TrustMark Q ONNX` + `OfflineProvenanceRegistry`) subsystems, and executing the **preregistered `>= 150`-cluster empirical benchmark** evaluating research hypotheses **H1–H3** against scalar-averaging baselines.

### Strict Exclusions (Preserve Boundary Discipline)
- Do **not** build the production Manifest V3 Chrome extension yet (`Mission 06`).
- Do **not** deploy cloud inference APIs or remote upload services (`TB-5` local-only default remains mandatory).
- Do **not** train frontier generative models or multi-gigabyte diffusion detectors on a `4 GB VRAM` laptop; prefer audited ONNX / SafeTensors pretrained checkpoints whose **code AND weight licenses** are verified independently under `cryptolens-model-governance` (explicitly isolating `NC` / non-commercial weights like TruFor if evaluated only in research-benchmark profiles vs permissive OSS runtime adapters).
- Do **not** modify `D:\Project\Skills` (`31` central skill directories) or delete broken WSL2 Debian.

---

## 2. Mandatory Mission 05 Skills & Protocols

Before starting `M05-T01`, activate and record in `reports/mission-05/skill-execution-matrix.md` and `skill-utilization-log.jsonl`:
- **Process / Gravitas:** `gravitas`, `gravitas-highstakes`, `writing-plans`, `executing-plans`, `verification-before-completion`
- **Forensics & Localization:** `cryptolens-tamper-localization`, `cryptolens-image-forensics`, `cryptolens-onnx-inference`, `cryptolens-model-governance`, `cryptolens-dataset-governance`
- **Fusion & Assurance:** `cryptolens-evidence-fusion`, `cryptolens-adversarial-testing`, `cryptolens-reproducibility`, `cryptolens-privacy-engineering`
- **Methodology & Statistics:** `experimental-design`, `statistical-power`, `statistical-analysis`, `scientific-critical-thinking`, `research-lookup`, `citation-management`

---

## 3. Core Work Packages for Mission 05

1. **`M05-T01` — Independent Mission 04 Baseline Revalidation**: Verify `>= 455` existing tests (`Python` + `Rust`), `validate_skills.py`, `test_skill_activation.py`, `doctor.py`, `acquire_watermark_models.py --verify-only`, clean Git history, and `RUSTSEC-2023-0071` non-suppressed audit posture.
2. **`M05-T02` — Passive Forensics & Localization Model Governance Audit**: Evaluate candidate passive models (`TruFor`, `IMDL-BenCo` baselines, classical ELA / JPEG-ghost / noiseprint-style frequency features) isolating non-commercial licenses (`TruFor` SA/research-only vs permissive baselines), export/pin SHA-256 in `models/model-lock.json` using `.onnx`/`.safetensors` (no `CWE-502` pickle loading).
3. **`M05-T03` — Calibrated Classical + Neural Passive Forensic Adapters**: Implement bounded passive adapters outputting pixel heatmaps/masks, split calibration temperature scaling / conformal prediction / ECE metrics, OOD degradation abstain detectors (`DEGRADED_OR_OOD_ABSTAINED`), and strict memory/pixel ceilings (`<= 4 GB VRAM` / `<= 8 GB RAM` safe).
4. **`M05-T04` — Non-Circular Spatial vs Passive Mask Comparison**: Evaluate pixel IoU / F1 / AUROC alongside cryptographic tile Merkle boundaries without conflating statistical anomalies with cryptographic proof (`Rule 8`).
5. **`M05-T05` — Preregistered `>= 150`-Cluster Empirical Benchmark (`H1–H3`)**: Collect/curate an un-leaked cluster-split dataset respecting `cryptolens-dataset-governance` licenses, run the preregistered protocol comparing CRYPTOLENS typed conflict-aware reconciliation vs naive weighted scalar averaging across benign post-processing (JPEG, resize, brightness, EXIF strip), authentic signed edits, splicing + re-sign, watermark transplantation, and diffusion/AI generation (`Rule 13`: preserve negative & contradictory results).
6. **`M05-T06` — Statistical Analysis, Differential Rust/Python Parity, Mutation Testing & Closure**: Run paired/clustered hypothesis tests with 95% Wilson/bootstrap CIs, extend `cryptolens-policy` passive calibration tests, run M05 security mutation campaign (`>= 30` mutants), and prepare Mission 06 (MV3 Browser Extension & Paper Manuscript) brief.

---

## 4. Open Technical Debt Inherited by Mission 05

1. **Resolution-Dependent TrustMark Logit Calibration (`RISK-M04-01`)**: Measure per-resolution logit distributions (`256`, `512`, `1024+`) across diverse natural photography & AI textures before freezing multi-modal calibration thresholds.
2. **Spatial (`src/cryptolens_ref/spatial.py`) Branch Coverage (`85%`) & Watermark Branch Coverage (`78–94%`)**: Improve unit/branch coverage where appropriate while adding passive evidence tests.
3. **`RUSTSEC-2023-0071` (`rsa v0.9.10` via `c2pa 0.92.5`)**: Re-audit `crates.io` releases for patched `c2pa` / `rsa` updates at `M05-T01`.
