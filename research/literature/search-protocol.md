# CRYPTOLENS Literature Search Protocol

- **Protocol Date**: 2026-12-07
- **Primary Investigator**: Aaryan Singh (Autonomous Research Execution — Mission 00)
- **Databases & APIs Queried**:
  1. arXiv Atom API (`export.arxiv.org/api/query`) — ID resolution + structured title/abstract queries
  2. OpenAlex Works REST API (`api.openalex.org/works`) — title/DOI/citation metadata
  3. GitHub REST API (`gh api`) — repository license, default branch, and latest commit SHA
  4. Grounded Web Search (`search_web`) — IACR ePrint, C2PA specs, NIST publications, dataset terms, conference videos
- **Temporal Scope**: Foundational historical literature (1976–2023) through current 2024–2026 provenance, watermarking, and forensic benchmarks.
- **Inclusion Criteria**:
  - Peer-reviewed security/vision/forensics literature (IEEE S&P, CVPR, ICCV, ICML, ICLR, NeurIPS, IEEE TIFS, TCSVT, Measurement, JVCIR), foundational monographs, or active preprints/technical reports directly addressing Tracks A–G.
  - Verifiable title, authors, year, and primary identifier (DOI, arXiv ID, ePrint ID, or official standards URL).
- **Exclusion Criteria**:
  - False-positive identifier collisions caught during API screening (e.g., unrelated astrophysics/physics/RL preprints).
  - Unverified citations or promotional marketing claims lacking primary technical backing.
  - Paywalled full texts are recorded with honest screening depth (`Metadata Verified` / `Abstract Verified`) rather than fabricating full-text extraction claims.
