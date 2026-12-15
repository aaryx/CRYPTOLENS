# CRYPTOLENS Research Manuscript (`research/paper/`)

- **`main.tex`**: Full publication-quality academic manuscript (*CRYPTOLENS: Privacy-Preserving Conflict-Aware Media Provenance Verification and Tamper Localization*) aligned 1:1 with [`reports/mission-12/claim-evidence-ledger.json`](../../reports/mission-12/claim-evidence-ledger.json).
- **`supplementary-material.tex`**: Extended formal Belnap transition rules, all 40 official `c2pa-rs` interoperability rows, full M07/M12 confusion & error matrices, and artifact checklists.
- **`references.bib`**: `69` verified BibTeX references cross-checked against arXiv API, Crossref DOI, and official C2PA specifications.
- **`claim-evidence-map.md`**: Per-claim mapping tying every numeric table, CI, $p$-value, and limitation in `main.tex` directly to repository data artifacts.

## Compilation Instructions

```powershell
# Using Tectonic (verified cleanly with Tectonic 0.17.0):
tectonic -X compile research/paper/main.tex
tectonic -X compile research/paper/supplementary-material.tex

# Or standard LaTeX + BibTeX:
pdflatex main && bibtex main && pdflatex main && pdflatex main
```

> [!NOTE]
> Author affiliation and ORCID metadata fields carry explicit `[AUTHOR CONFIRMATION REQUIRED]` markers for lead researcher Aaryan Singh prior to any external submission.
