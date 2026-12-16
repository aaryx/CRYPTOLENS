# CRYPTOLENS — Human Review Package Manifest (`M13-T02`)

- **Package Root (Local Gitignored Staging Directory):** `dist/consilium-v0.3.0-preview-review-package/` (`102` packaged files + `SHA256SUMS.txt` = `103` files)
- **Portable Archive (Local Gitignored ZIP):** `dist/cryptolens-v0.3.0-preview-human-review-package.zip` (`2,107,997` B / `2.01 MiB`, `sha256:5202f3c8822cc61fa04186377c9978dfbe802ee66fbee3cc2160e02e6b859ee8`, `testzip() == None`)
- **Source Baseline Commit:** `5ad5b87debb9c1c84c4786227cfb3a8263068c56` (`v0.3.0-preview` / `RESEARCH_PREVIEW_READY_WITH_DISCLOSED_LIMITATIONS`)
- **Integrity Manifest Inside Package:** `dist/consilium-v0.3.0-preview-review-package/SHA256SUMS.txt` (`sha256:bab1d7ad8e32f33e882a7de0d0d06f8d417d965b10d7b08b2477c82aa00e4eff`, `102/102` verified)

---

## 1. Contents Included in the Portable Review Package

1. **Review Guides & Decision Gates (`review_guides/`):**
   - `REVIEW_PACKAGE_INDEX.md` — reviewer orientation, reading order, and verification commands.
   - `AUTHOR_CONFIRMATION_FORM.md` — [author-confirmation-gate.md](./author-confirmation-gate.md) (`10` pending author confirmation gates).
   - `VENUE_SUITABILITY_ASSESSMENT.md` — [venue-suitability-assessment.md](./venue-suitability-assessment.md) (verified venue comparison).
2. **Compiled Manuscript, Supplement & Evidence Map (`paper/`):**
   - `main.pdf` (`10` pp., `374,200` B), `main.tex`, `supplementary-material.pdf` (`2` pp., `79,509` B), `supplementary-material.tex`, `references.bib` (`37` verified entries), `tables_generated.tex`, `claim-evidence-map.md`, `author-review-checklist.md`, `README.md`.
3. **Publication Figures (`figures/`):**
   - `fig1_architecture_overview.{pdf,png,svg}` through `fig6_latency_and_memory.{pdf,png,svg}` (`18` files).
4. **Reproducibility & Summary Evidence (`reproducibility/`):**
   - `README.md` (`research/artifact/README.md`), `CHECKSUMS.sha256` (`77` entries), `reproduce_mission12_clean.py`, `models/model-lock.json`, `schemas/*.schema.json` (`16` Draft 2020-12 schemas), `evaluation/*` (`research/evaluation/` summary JSONs & README), `methodology/*` (`research/methodology/` protocols), and `datasets/*` (JSON dataset manifests & indices only).
5. **Limitations, Governance & Security Disclosures (`limitations_and_disclosures/`):**
   - `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, `SECURITY.md`, `RESEARCH_ETHICS.md`, `RESEARCH_CHARTER.md`.
   - Mission 12 & 12.1 governance, security, and audit reports (`rustsec-final-assessment.md`, `release-readiness-summary.md`, `submission-readiness-checklist.md`, `dataset-governance-report.md`, `reproducibility-verification.md`, `c2pa-interop-validation.md`, `image-localization-benchmark.md`, `statistical-inference-report.md`, `external-audit-handoff.md`, `manuscript-audit-report.md`, `claim-correction-ledger.json`, `publication-readiness-report.md`, `verification-evidence.json`, `github-publication-report.md`).

---

## 2. Strictly Excluded Artifacts (Verified Zero Inclusion)
- **Raw External Media & Restricted Datasets (`data/raw/`, MS-COCO `val2017` / `CocoGlide` images, `c2pa-rs` raw fixtures, Wikimedia CC0 videos):** Excluded (`0` media files packaged).
- **Pretrained Neural Weights (`*.onnx`, `*.safetensors`, `*.pt`, `*.pth`, `*.ckpt`, `models/` binaries):** Excluded (`0` weight binaries packaged; non-commercial `TruFor` never bundled).
- **Private Signing Keys & Local Test Certs (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.crt`):** Excluded (`0` key/certificate files packaged).
- **Gitignored Ground-Truth / Sealed Raw Outputs (`sealed_predictions_v1.jsonl`, `m07_cohort_ground_truth.json`):** Excluded (`0` gitignored raw prediction/ground-truth files packaged).
