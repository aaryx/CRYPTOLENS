"""Structured diagnostics, conflict explanations, and non-overclaiming limitations."""

from __future__ import annotations

from typing import Any


def build_limitations(
    *,
    provenance_status: str,
    signer_trust: str,
    spatial_proof: str,
    forensic_suspicion: str,
    abstained: bool,
    extra_limitations: list[str],
) -> list[str]:
    lims = [
        "Automated media verification cannot establish real-world truthfulness of depicted scenes (Rule 6).",
    ]
    if provenance_status == "NO_PROVENANCE":
        lims.append("Missing provenance metadata is not evidence of manipulation (Rule 7).")
    if signer_trust == "TRUSTED_OFFLINE_UNCHECKED":
        lims.append("Offline verification mode could not check live OCSP/CRL certificate revocation after bundle issuance.")
    if spatial_proof == "ROOT_ONLY_BROKEN_UNLOCALIZABLE":
        lims.append("ROOT_ONLY spatial verification lacks authenticated tile leaf hashes or sibling proofs and cannot localize modified regions.")
    if forensic_suspicion in ("LOW_ANOMALY", "ELEVATED_ANOMALY_CALIBRATED"):
        lims.append("Passive forensic signals are statistical indicators, never cryptographic proof (Rule 8).")
    if abstained:
        lims.append("Verification abstained on inconclusive or degraded evidence to avoid misleading certainty.")
    for item in extra_limitations:
        if item not in lims:
            lims.append(item)
    return lims


def make_conflict(conflict_id: str, code: str, evidence_ids: list[str], severity: str, explanation: str) -> dict[str, Any]:
    return {
        "conflict_id": conflict_id,
        "conflict_code": code,
        "evidence_ids": sorted(evidence_ids),
        "severity": severity,
        "explanation": explanation,
    }
