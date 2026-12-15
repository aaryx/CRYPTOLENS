# CRYPTOLENS — Manuscript & Artifact Submission-Readiness Checklist (`M12-T41`)

| Readiness Item | Verification Status | Evidence / Action Required Before External Submission |
|---|---|---|
| **Unverified Author Fields Flagged Explicitly** | **CHECKED** | Author `Aaryan Singh` listed; **affiliation and ORCID marked `[AUTHOR CONFIRMATION REQUIRED]`** cleanly (never fabricated). |
| **Bibliography Traceability (`references.bib`)** | **VERIFIED** | Every entry cross-checked via arXiv API, Crossref DOI, or primary spec (`69` entries including `Holm1979`, `C2PASpec22`, `ICWSM2026C2PATrust` authors verified). |
| **Claim-Evidence Traceability (`claim-evidence-map.md`)** | **VERIFIED** | Every numeric claim, CI, $p$-value, latency, and null outcome maps verbatim to `experiments/mission-{07,08,09,10,11,12}/*.json`. |
| **Negative & Null Results Preserved Explicitly (`Rule 13`)** | **VERIFIED** | Includes M07 `H3` NULL (`p=1.0`), `TruFor` procedural ISP `80%` FPR, `TrustMark` 50% crop `0%` survival, `E3` real-motion `VCF-01` 2/12 misses, HW WebGPU `BLOCKED`. |
| **Non-Commercial Weight & License Isolation (`Rule 14`)** | **VERIFIED** | `TruFor` strictly labeled `[RESEARCH-ONLY]` & excluded from OSS distribution; raw external media excluded via `.gitignore`. |
| **Hardware WebGPU Non-Overclaiming** | **VERIFIED** | Reported as `BLOCKED / NOT_VERIFIED` on host Chrome 158; WARP/SwiftShader anti-spoofing documented. |
| **External Third-Party Security Audit Disclosure** | **VERIFIED** | Explicitly states `no external independent third-party audit has been performed` and retains unsuppressed `RUSTSEC-2023-0071`. |
| **LaTeX Source & Compiled PDF Verification** | **PENDING (Phase L)** | Will compile cleanly with official `Tectonic 0.17.0` once `E2` & `M12-T23` complete (`0` undefined refs / missing citations). |
| **Human Approval Gate Before Public Submission** | **REQUIRED** | Lead researcher (`Aaryan Singh`) must approve final prose, declarations, target venue formatting (`IEEEtran`/`ACM`), and arXiv/journal upload. |
