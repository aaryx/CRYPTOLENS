# CRYPTOLENS — Mission 12.1 (`SCRIPTOR`) Final Manuscript Audit Report

- **Target Release**: `v0.3.0-preview` (`RESEARCH_PREVIEW_READY_WITH_DISCLOSED_LIMITATIONS`)
- **Base Verified Commit**: `f3148a49cee449fc8435ecd4fe7622ef3966d798` (Mission 12 `ATLAS` closure)
- **Audited Deliverables**:
  - [research/paper/main.tex](../../research/paper/main.tex) and [research/paper/main.pdf](../../research/paper/main.pdf) (`10` pages, `365.43 KiB` / `374,200` B, compiled cleanly via `Tectonic 0.17.0`)
  - [research/paper/supplementary-material.tex](../../research/paper/supplementary-material.tex) and [research/paper/supplementary-material.pdf](../../research/paper/supplementary-material.pdf) (`2` pages, `77.65 KiB` / `79,509` B, compiled cleanly via `Tectonic 0.17.0`)
  - [research/paper/references.bib](../../research/paper/references.bib) (`37` live-verified bibliographic entries)
  - [research/paper/tables_generated.tex](../../research/paper/tables_generated.tex) and [research/paper/claim-evidence-map.md](../../research/paper/claim-evidence-map.md)
  - [research/paper/author-review-checklist.md](../../research/paper/author-review-checklist.md) (`11` author confirmation gates)
  - [research/figures/](../../research/figures/) (`6` regenerated colorblind-safe Okabe-Ito vector PDF/SVG + 300-DPI PNG figures)

---

## 1. Summary of Manuscript & Evidence Corrections (`T01`–`T13`)

1. **Dataset Denominators (`T02`)**:
   - Audited `datasets/mission-12/external-benchmark-manifest.json` (`E2_cocoglide`: `120` rows, `60` fake / `60` real disjoint `coco_source_id`s) and `experiments/mission-12/e2_cocoglide_results.json`.
   - Corrected inconsistent "120 pairs" phrasing in [image-localization-benchmark.md](../mission-12/image-localization-benchmark.md) to **`60` real/GLIDE-inpainted pairs (`120` total images: `60` manipulated + `60` real controls)** and standardized `60 pairs / 120 img` (`SAFIRE` subset: **`15 pairs / 30 img`**) across `main.tex`, `tables_generated.tex`, `publication-tables.md`, `fig4`, `claim-evidence-map.md`, `research/evaluation/README.md`, `simulated-peer-review.md`, `mission-12-closure-report.md`, and `CHANGELOG.md`.
   - Disclosed the `SAFIRE` protocol deviation (`15` pairs / `30` images executed under `~18.51 s/image` CPU budget vs `20` pairs / `40` images originally planned in `mission-12-external-protocol.json`).

2. **Architecture Conceptual Hierarchy (`T03`)**:
   - Eliminated conflicting "four-plane", "six-plane", and "seven-plane" wording across the manuscript, figures, and reports (including residual "Verification Planes" wording in [systematic-literature-review.md](../mission-12/systematic-literature-review.md)), and aligned Figure 1 (`fig1_architecture_overview`) + [README.md](../../README.md) verdict identifiers strictly to `SPATIAL_INTEGRITY_VIOLATION` in `crates/cryptolens-policy/src/fusion_v2.rs`.
   - Standardized the implemented 5-level hierarchy verified directly in `crates/cryptolens-policy/src/{fusion_v2.rs,dependency_graph.rs}` and `src/cryptolens_ref/video/fusion_video.py`:
     1. **6 Verification Dimensions**: `5` automated technical dimensions (signed-claim auth, cryptographic byte/tile/frame integrity, offline PKI trust policy, proactive soft-binding lookup, passive statistical localization) + `1` explicit non-automatable boundary (real-world scene truthfulness).
     2. **4 Technical Evidence Sources**: C2PA provenance/PKI, RFC 9162 spatial/temporal Merkle proofs, `TrustMark Q` watermarking, passive CV/video analyzers.
     3. **7 `EvidenceClass` Categories**: `CRYPTOGRAPHIC_FACT`, `TRUST_POLICY_OBSERVATION`, `SIGNER_ASSERTION`, `SPATIAL_INTEGRITY_PROOF`, `WATERMARK_OUTPUT`, `PASSIVE_FORENSIC_PREDICTION`, `OPERATIONAL_STATE`.
     4. **4-Valued `BelnapState` Logic**: `{SUPPORTED_ONLY, OPPOSED_ONLY, BOTH_SUPPORTED_AND_OPPOSED, NEITHER}` across `10` typed `Predicate` propositions, after cycle-bounded DAG deduplication (`<=256` nodes, `<=512` edges, depth `<=32`, fixing stale `<=64` references).
     5. **Conflict Reconciliation & Policy Output**: `CF-01`–`CF-09` (image) and `VCF-01, VCF-02, VCF-04, VCF-05` (video, removing stale `VCF-03` implications) plus non-masking selective abstention.

3. **Statistical Claim Audit (`T04`)**:
   - Recomputed and verified exact numerators/denominators directly against `hypothesis_results.json`, `confirmatory_ablation_results.json`, `m12_sealed_reanalysis.json`, `e1`–`e4` JSONs, and `sealed_predictions_v1.jsonl`:
     - Full-cohort MVR: `0.0049` (`5/1,020`) vs `0.3333` (`340/1,020`, `H1a` raw $p = 4.28 \times 10^{-50}$, Holm $p < 10^{-30}$) and `0.1108` (`113/1,020`, `H1b` raw $p = 6.16 \times 10^{-33}$, Holm $p < 10^{-30}$).
     - Benign covered FPR (`H2`): `0.0000` (`0/493` covered benign items; `0/170` clusters, exact Clopper–Pearson 95% CI `[0.0000, 0.0215]`) vs `0.1793` item-level (`66/368` items; `33/170 = 0.1941` clusters, Holm $p = 4.66 \times 10^{-10}$).
     - Post-hoc matched-coverage reanalysis of existing M07 sealed outputs (`n=945`, `92.65%` coverage, `75` abstentions: `58 S5`, `17 S2`): `0.0042` (`4/945`, cluster CI `[0.0010, 0.0085]`) vs `0.1185` (`112/945`, `-11.43 pp` / `-96.4%` relative), explicitly accounting for `m07_src_076_S5` (`ABSTAIN` yet scored in full-cohort MVR `5/1,020`).
     - Preserved `H3` null (`0.0402` = `38/945` covered selective risk vs `0.0382` = `39/1,020` forced fallback, `(1,0)` cluster, Holm $p = 1.0000$). Clarified in `supplementary-material.tex` that `38` covered selective errors comprise `34` non-major `S3` misses plus `4` covered major violations (`2 S5`, `2 S4`).

4. **External Validity, C2PA Interoperability & Security Claim Scoping (`T05`–`T07`)**:
   - Explicitly distinguished `CocoGlide`'s provenance: external to CRYPTOLENS development splits (`0` SHA/COCO-ID overlap, `min dHash = 8`), yet originally introduced by the `TruFor` authors (Guillaro et al., CVPR 2023)—so `TruFor` evaluation tests cross-framework portability, whereas `SAFIRE` and `classical_ela_noise_v1` have no co-design relationship to `CocoGlide`.
   - Removed contradictory draft text in [c2pa-interop-validation.md](../mission-12/c2pa-interop-validation.md) (`25` JPG, `4` PNG, `5` WebP, `6` MP4 = `40` fixture inputs), framing `M12-E1` strictly as offline behavioral regression testing rather than formal C2PA certification, and separating `untrusted_signer` (`14`), `no_cryptographic_provenance` (`10`), `cryptographic_integrity_failure` (`4`), fail-closed unsupported/polyglot rejections (`10`, `exit=3`), and resource-cap rejections (`2`, `exit=5`).
   - Scoped security claims strictly: policy dominance (`P(ABSTAIN | detected hard violation) = 0`) applies at the reconciliation layer over *detected* violations (not parser completeness over erased `APP11` markers like `076_S5`); zero outbound network egress reflects instrumented test boundaries (`offline_strict`, Python traps, Chrome 158 MV3 E2E) rather than unconditional host safety; zero observed benign/watermark FPs retain exact finite-sample Clopper–Pearson upper bounds (`<=0.0215` and `<=0.1157`).

5. **Bibliography, Figures, Reproducibility & Submission Gates (`T08`–`T13`)**:
   - Audited all `37` entries in `references.bib` live against arXiv API and Crossref API: fixed incomplete author lists in `Lin2014COCO` (`10` authors), `Ma2024IMDLBenCo` (`11` authors), `Nemecek2026AuthenticatedContradictions` (`4` authors), and `Ziglio2026PartialC2PA` (`6` authors), aligned `Zhu2025Mesorch` (`Jizhe Zhou`), fixed the `ICWSM2026C2PATrust` citation key mismatch (`[31? ]` resolved), and pruned unverified/uncited BibTeX clutter.
   - Improved abstract readability by trimming dense inline CI/p-value clutter while keeping exact statistics in Section 4, Tables 2–4, and `claim-evidence-map.md`. Standardized binary IEC `MiB`/`GiB` units for model/memory footprints (`TruFor` `262.93 MiB`, `SAFIRE` `370.72 MiB` / `~3.61 GiB` [`3,696.26 MiB`] peak RAM, `RelayFormer` `1,051.55 MiB` [`1.03 GiB`], `<47.7 MiB` [`50 MB`] ceiling), promoted `Figure 2` to full-width `figure*` for label legibility, clarified the `*` peak-working-set marker in `Figure 6`, and aligned `simulated-peer-review.md` (`10` pp., `ICWSM2026C2PATrust`) and `research/paper/README.md`.
   - Regenerated all `6` figures (`research/figures/`) and `tables_generated.tex`, verified `reproduce_mission12_clean.py` in `--mode smoke` and `--mode full` (explicitly documenting what it reproduces vs full rebuilds/detector reruns in `research/artifact/README.md`), compiled and page-by-page visually inspected `main.pdf` (`10` pp.) and `supplementary-material.pdf` (`2` pp.), created [author-review-checklist.md](../../research/paper/author-review-checklist.md) with all unconfirmed fields explicitly pending, and retained all `3` RustSec advisories (`RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, `RUSTSEC-2024-0370`), `BLOCKED` hardware WebGPU, and `NOT_PERFORMED` external third-party audit transparently.

## 2. Confirmed Critical CI Defect Remediation (`2026-12-16`)

During pre-closure `T01` / `T14` verification on `2026-12-16`, synthetic `7`-day leaf certificates generated on `2026-12-08` in non-sealed test corpora (`datasets/pilot/`, `experiments/c2pa-feasibility/`, and `experiments/c2pa-adversarial/`) expired, exposing two defects:
1. Non-expiry test fixtures failed under real wall-clock verification (`16` tests in `adversarial_corpus_tests.rs`, `2` in `tests/test_privacy_offline.py`, `1` in `tests/test_m10_product_and_parity.py`).
2. `src/cryptolens_ref/product/__init__.py` mapped an expired-without-TSA certificate (`trust_state="expired_without_tsa"`, `raw_codes` containing `"claimSignature.validated"`) to `cryptographic_provenance.status = "inconclusive"` while Rust `verify.rs` mapped it to `"invalid"`.

Minimal remediation was executed strictly within the critical-defect exception without modifying sealed Mission 07/09/12 statistical outputs: extended synthetic test fixture cert lifetimes to `3,650` days (leaving `07_expired_cert_no_tsa.jpg` intentionally expired), aligned `build_python_unified_audit_report` expired-cert status/signature parity with Rust `verify.rs` plus regression assertions in `tests/test_m10_product_and_parity.py`, and refreshed `experiments/wasm-c2pa-probe/wasm_probe_results.json` via headless Chrome. Post-remediation verification passed `250/250` Rust tests, `609/609` Python tests, all `web/` typecheck/build/audit/security checks, `reproduce_mission12_clean.py --mode full`, and `71/71` skill checks.
