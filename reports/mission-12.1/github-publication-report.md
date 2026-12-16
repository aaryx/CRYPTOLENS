# CRYPTOLENS — Mission 12.1 (`SCRIPTOR`) GitHub Publication & CI Verification Report

- **Repository**: `https://github.com/aaryx/CRYPTOLENS.git` (`main`)
- **Authenticated GitHub Account**: `aaryx` (`gh auth status`: active, scopes `gist, read:org, repo, workflow`)
- **Prior Mission 12 Verified Commit**: `f3148a49cee449fc8435ecd4fe7622ef3966d798`
- **Validated Scoped Sequence**: `5d170f70772b2920435cab6ebd1230f83f88f95b` -> `62523d27b63d58f709ba239abc8824c12a5368ce` -> `688574c8753f259f896b6ee553ca3537066dc593` -> `ca031c9a3856fbc8ddfbddedc8f87d2b1256bf61` -> `d36ba8853586a5bd0ab45cf82b939047d5f445bd` -> `bd11894c9004d66f4b4a243a562e3a52361bece5` -> final audit-ledger closure commit
- **Push Mode**: Fast-forward (`main -> main`, zero force-pushes)
- **External Venue / Registry Posture**: No arXiv, conference, or journal submission performed; no Cargo/PyPI/CWS/v1.0 publication triggered (`v0.3.0-preview` / `RESEARCH_PREVIEW_READY_WITH_DISCLOSED_LIMITATIONS`).

---

## 1. Mission 12.1 Commit Sequence Pushed Prior to Final Report Closure

| Order | Commit SHA | Subject | Scope |
|---|---|---|---|
| `1` | `5d170f70772b2920435cab6ebd1230f83f88f95b` | `fix(tests): extend M01/M02 test certs and align expired-cert parity` | Critical 7-day fixture cert expiry remediation + Python `cryptographic_provenance` parity + WASM probe refresh |
| `2` | `62523d27b63d58f709ba239abc8824c12a5368ce` | `fix(research): reconcile evaluation denominators and claim terminology` | Denominator (`60p/120i`, `15p/30i`), 5-layer architecture hierarchy, M07/M12 stats, `E1` 40-fixture scoping, regenerated figures/tables |
| `3` | `688574c8753f259f896b6ee553ca3537066dc593` | `docs(paper): complete manuscript evidence and formatting audit` | Live-verified `37` BibTeX entries, `main.tex`, `main.pdf` (`10` pp.), `supplementary-material.tex`, `supplementary-material.pdf` (`2` pp., `77.65 KiB`) |
| `4` | `ca031c9a3856fbc8ddfbddedc8f87d2b1256bf61` | `docs(release): finalize research-preview submission checklist` | `README.md`, `CHANGELOG.md`, `research/artifact/README.md`, `CHECKSUMS.sha256` (`77` entries), `author-review-checklist.md`, `reports/mission-12/*`, `reports/mission-12.1/*` |
| `5` | `d36ba8853586a5bd0ab45cf82b939047d5f445bd` | `docs(release): record Mission 12.1 GitHub publication and CI verification` | Verified CI (`49816942706`), Reproducibility (`49816942720`), and Security (`49816942708`) outcomes recorded (`d36ba88` subsequently verified on `CI` `49820058039`, `Reproducibility` `49820058314`, `Security` `49820058010`) |
| `6` | `bd11894c9004d66f4b4a243a562e3a52361bece5` | `docs(paper): finalize figure/diagram labels, MiB/GiB units, and PDF layout` | Aligned `SPATIAL_INTEGRITY_VIOLATION` in `fig1` & `README.md`, promoted Fig 2 to `figure*`, clarified Fig 6 `*` peak marker, standardized IEC `MiB`/`GiB` units, updated `systematic-literature-review.md` & `simulated-peer-review.md`, recompiled `main.pdf` (`374,200` B = `365.43 KiB`) & `supplementary-material.pdf` (`79,509` B = `77.65 KiB`), refreshed `CHECKSUMS.sha256` (`77` entries) |

---

## 2. Verified Remote GitHub Actions Results on `bd11894c9004d66f4b4a243a562e3a52361bece5`

| Workflow | Run ID | Overall Conclusion | Per-Job Breakdown |
|---|---|---|---|
| **CI** | `49823071763` (`https://github.com/aaryx/CRYPTOLENS/actions/runs/49823071763`) | **`success`** | `WASM Build, Parity & Browser Security (Ubuntu)`: `success` (`7m37s`)<br>`macOS Build & Security Smoke (macos-latest)`: `success` (`4m4s`)<br>`Build & Test (ubuntu-latest)`: `success` (`5m50s`)<br>`Linux Rust Coverage (llvm-cov)`: `success` (`3m18s`)<br>`Build & Test (windows-latest)`: `success` (`13m7s`) |
| **Reproducibility** | `49823071703` (`https://github.com/aaryx/CRYPTOLENS/actions/runs/49823071703`) | **`success`** | `Deterministic Corpus, Model Lock & Doc Link Verification`: `success` (`10s`) |
| **Security** | `49823071808` (`https://github.com/aaryx/CRYPTOLENS/actions/runs/49823071808`) | **`failure`** *(expected unsuppressed RustSec policy)* | `Cargo Deny (Licenses, Bans, Sources)`: `success`<br>`Generate SPDX SBOM`: `success`<br>`Repository Secret & Boundary Audit`: `success`<br>`Cargo Audit (Unsuppressed Advisories)`: `failure` (`RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`, `RUSTSEC-2024-0370` intentionally unsuppressed) |
