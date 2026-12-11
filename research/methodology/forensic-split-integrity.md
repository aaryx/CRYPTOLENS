# CRYPTOLENS Mission 05 — Dataset Split Integrity & Governance Audit (`M05-T04`)

**Primary Skills:** `cryptolens-dataset-governance`, `cryptolens-research-integrity`, `cryptolens-reproducibility`

## 1. Split Separation Verification Rules

1. **Cluster-Level Assignment (`source_id`):** All `8` variants (authentic + 2 benign + 5 manipulation families) derived from one base source remain atomically in either `calibration` (`fsrc_00..05`, `fsyn_00..01`) or `pilot_eval` (`fsrc_06..11`, `fsyn_02..03`). Zero derived siblings cross split boundaries.
2. **External Donor Isolation:** Disjoint donor patches (`seed=7701` vs `seed=7702`) ensure spliced pixel regions in `pilot_eval` never originate from `calibration` donor textures.
3. **Deduplication & Alias Screening:** Excluded `skimage.data.cat()` (`== data.chelsea()`) to prevent cross-split identical-photo leakage. Automated SHA-256 uniqueness assertion enforces zero byte-identical assets across records.
4. **Upstream Candidate Corpora Audit (`Columbia`, `COVERAGE`, `CASIA`, `CoCoGlide`, `NIST OpenMFC`):** Reviewed in [dataset-register.md](file:///d:/Project/CRYPTOLENS/research/datasets/dataset-register.md); commercial/redistribution restrictions prohibit committing raw third-party corpora to Git, so `datasets/forensics/` hosts reproducible local offline fixtures plus hashed manifests only while preserving `CoCoGlide` / `CASIA` / `OpenMFC` protocol conventions (`0=authentic`, `255=manipulated`, empty authentic masks kept cleanly in denominators).
