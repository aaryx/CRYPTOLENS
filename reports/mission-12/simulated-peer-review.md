# M12-T38: Simulated Multi-Perspective Peer Review (`ATLAS`)

> **CRITICAL TRANSPARENCY NOTICE**: This document is a **simulated internal structured peer-review exercise** conducted during Mission 12 using the `peer-review` and `scientific-critical-thinking` protocols. It is **not** an external blind conference/journal review (`[PROPOSAL / INTERNAL CRITIQUE]`).

- **Manuscript Audited**: [main.tex](file:///d:/Project/CRYPTOLENS/research/paper/main.tex) (`main.pdf`, 10 pages) & [supplementary-material.tex](file:///d:/Project/CRYPTOLENS/research/paper/supplementary-material.tex) (`supplementary-material.pdf`, 2 pages)
- **Claim Ledger Cross-Check**: [claim-evidence-map.md](file:///d:/Project/CRYPTOLENS/research/paper/claim-evidence-map.md)

---

## Reviewer A — Applied Cryptography & Formal Reasoning

- **Summary Recommendation**: *Strong Accept (subject to minor clarifications on non-C2PA container scope and `rsa` crate lineage).*
- **Strengths**:
  1. Clear separation of cryptographic claim authentication, byte/tile modification proofs, PKI trust anchors, soft-binding hints, and statistical heuristics—explicitly rejecting the real-world-scene-truthfulness fallacy.
  2. Policy Dominance Invariant ($P(\texttt{ABSTAIN} \mid \text{detected hard violation}) = 0$) is formally defined at the reconciliation layer and verified across `S0`–`S5`, with residual `3/5` MVR causes traced to destructive fixed-offset `APP11` byte zeroing (`049_S5`, `133_S5`, plus `076_S5` marked `ABSTAIN`) rather than Belnap reasoning flaws.
  3. Matched-coverage MVR analysis (`n=945` identical subset: `0.0042` vs `0.1185`) closes the selective-abstention confound cleanly.
- **Critiques & Actionable Revisions Required**:
  - *(Major-A1)* Clarify why `c2pa-rs` WebP fixtures exit fail-closed (`exit=3`): WebP container support is intentionally omitted from `v0.3.0-preview` (`supported formats: JPEG, PNG, MP4/H.264`), rather than failing cryptographic validation silently. *(Addressed in manuscript Section 5.1 & Supplementary Table 1.)*
  - *(Minor-A2)* Explicitly note that `RUSTSEC-2023-0071` (`rsa 0.9.10`) originates strictly from `c2pa 0.92.5`'s transitive X.509/COSE dependencies and that no RSA private signing key operation is invoked in CRYPTOLENS's Ed25519/ES256 workflows. *(Stated in Section 6 & `rustsec-final-assessment.md`.)*

---

## Reviewer B — Multimedia Forensics, Watermarking & Computer Vision

- **Summary Recommendation**: *Accept with Honest Scope Limitations.*
- **Strengths**:
  1. Unusually candid preservation of negative results (`H3` null, `TrustMark Q` `0/30` on `crop_center_50pct`, `80%` procedural-ISP false alarm rate on `TruFor`, `91.7%` advisory temporal flag on real moving Wikimedia CC0 clips, and `SAFIRE` `0.6667` clean-image FPR on `CocoGlide`).
  2. Genuine external diffusion-inpainting benchmark (`nebula/CocoGlide`, `60` pairs / `120` images; `TruFor`-author OOD test set) with zero COCO-ID or perceptual-hash leakage (`dHash >= 8`), plus genuine `B=12` moving-camera validation (`scene_aware` tIoU `0.3107` vs `0.1488`, $p=0.00684$).
- **Critiques & Actionable Revisions Required**:
  - *(Major-B1)* On `CocoGlide`, explain why `TruFor` CPU inference latency differs by nearly $27\times$ between `512px` resized inputs (`1.20–3.41 s`) and native `2048x1365` JPEG (`92.80 s`, `3.73 GiB` working set): users on 8 GB laptops must understand resolution scaling trade-offs. *(Fixed by benchmarking both `512px` and native `2048x1365` in `M12-T23`, visualizing both in Figure 6, and recording true `GetProcessMemoryInfo` MiB.)*
  - *(Minor-B2)* Distinguish `TrustMark Q` BCH error correction from geometric synchronization: bit resilience to blur/resize/Q50 (`0.8333–1.0000`) does not extend to unanchored spatial cropping (`0.0000`). *(Explicitly framed in Section 5.3.)*

---

## Reviewer C — Systems Security, Browser Privacy & Software Supply Chain

- **Summary Recommendation**: *Accept (Pending External Third-Party Audit Prior to Production Deployment).*
- **Strengths**:
  1. Direct end-to-end Win32 OS working-set telemetry via fixed 64-bit `GetProcessMemoryInfo` (`3818.89 MiB` peak -> `48.86 MiB` after `unload_all()`), alongside empirical `0` socket/DNS traps in Python and `0` remote fetches across 40 `c2pa-rs` fixtures (including `cloud.jpg`/`ocsp.jpg`).
  2. Minimal Chromium MV3 permissions (`["activeTab","contextMenus","storage"]`, `script-src 'self' 'wasm-unsafe-eval'`), 9 `libFuzzer` harnesses, and fail-closed `cryptolens-evidence-bundle` verification.
- **Critiques & Actionable Revisions Required**:
  - *(Mandatory-C1)* During manuscript inspection, an earlier telemetry run emitted `0.0 MiB` due to 32-bit pseudo-handle truncation on Win32 `GetCurrentProcess()`, and Figure 2/3 legends obscured bar data/values. **Fix before acceptance.** *(Fixed in `run_m12_e2e_perf.py` & `generate_m12_figures.py`; all 6 PNGs re-inspected visually.)*
  - *(Minor-C2)* Keep hardware WebGPU status strictly `BLOCKED / NOT_VERIFIED` rather than hinting partial browser GPU acceleration. *(Maintained verbatim across abstract, Section 6, and closure artifacts.)*

---

## Reviewer D — Statistical Methodology, Reproducibility & Publication Governance

- **Summary Recommendation**: *Accept.*
- **Strengths**:
  1. Pre-registered Holm–Bonferroni family ($m=5$), explicit distinction between Major Violation Rate (`MVR_major_full`, formerly Misleading Verdict Rate in M01) vs selective risk, cluster bootstrap over `170` natural sources, and full reconciliation of historical M07 SHA lock / M09 LF-CRLF normalization without altering conclusions.
  2. Exact BibTeX/metadata verification (no phantom papers; `ICWSM2026C2PATrust` Crossref DOI verified), clean BibTeX/Tectonic compilation (`0` overfull boxes, `0` undefined refs/citations), and standalone `reproduce_mission12_clean.py`.
- **Critiques & Actionable Revisions Required**:
  - *(Resolved-D1)* Initial LaTeX pass left one orphan citation alias (`ICWSM2026C2PATrust`) rendering `[31? ]` on PDF page 2, unescaped `&` characters in BibTeX notes, and two overfull tables. *(All resolved cleanly; PDF re-read page-by-page to verify.)*
