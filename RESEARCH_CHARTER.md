# CRYPTOLENS Research Charter

**Title:** *CRYPTOLENS: A Privacy-Preserving Hybrid Framework for Digital Media Provenance Verification and Tamper Localization Using Applied Cryptography and Computer Vision*  
**Principal Investigator / Lead:** Aaryan Singh  
**Tagline:** Beyond Detection. Towards Verification.

## 1. Mission & Scientific Mandate

1. Research questions and falsifiable hypotheses govern engineering decisions; implementation convenience must never dictate scientific conclusions.
2. Verification outputs must strictly separate six distinct problems:
   - Authentication of signed claims (cryptographic fact relative to a key)
   - Evidence of file or pixel modification (exact digest / tile proof)
   - Signer identity & trust (PKI policy + trust-list + revocation state)
   - Provenance recovery (soft bindings / watermarks under explicit false-positive bounds)
   - Passive manipulation suspicion (statistical anomaly indicators, non-proof)
   - Real-world truthfulness (out of scope for automated media cryptography/CV)

## 2. Open-Science & Reproducibility Commitments

- Preserve negative, null, and contradictory results alongside positive findings.
- Separate code licenses, pretrained model-weight licenses, and dataset licenses independently.
- Maintain strict split isolation (by source asset/camera/video ID) and pre-specified evaluation metrics prior to running confirmatory benchmarks.
- Never publish or extrapolate unverified benchmark numbers or claim legal/forensic admissibility.

## 3. Permanent Operating Rules

All 20 Permanent Operating Rules defined in [AGENTS.md](./AGENTS.md) apply across every mission.
