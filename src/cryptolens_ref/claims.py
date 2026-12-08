"""Provenance claim & hard-binding axis evaluation."""

from __future__ import annotations

from .evidence import EvidenceClass, EvidenceRecord, VerificationStatus


def evaluate_provenance_axes(records: list[EvidenceRecord]) -> tuple[str, str, bool]:
    """Derive (provenance_status, content_integrity, claims_human_capture) from crypto + assertion records."""
    crypto = [r for r in records if r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT]
    assertions = [r for r in records if r.evidence_class == EvidenceClass.SIGNER_ASSERTION]

    claims_human = any(
        r.verification_status == VerificationStatus.VALID
        and r.attributes.get("digital_source_type") in ("digitalCapture", "human_capture")
        for r in assertions
    )

    if not crypto:
        return "NO_PROVENANCE", "NO_HARD_BINDING", claims_human

    statuses = {r.verification_status for r in crypto}
    if VerificationStatus.INVALID in statuses:
        return "INVALID_BINDING", "HARD_BINDING_BROKEN", claims_human
    if VerificationStatus.FAILED in statuses:
        return "MALFORMED_MANIFEST", "NO_HARD_BINDING", claims_human
    if statuses == {VerificationStatus.ABSENT}:
        return "NO_PROVENANCE", "NO_HARD_BINDING", claims_human
    if VerificationStatus.UNSUPPORTED in statuses:
        return "UNSUPPORTED", "NO_HARD_BINDING", claims_human
    if VerificationStatus.UNAVAILABLE in statuses:
        return "UNAVAILABLE", "NO_HARD_BINDING", claims_human
    if VerificationStatus.VALID in statuses:
        return "VERIFIED_BINDING", "HARD_BINDING_INTACT", claims_human
    return "UNAVAILABLE", "NO_HARD_BINDING", claims_human
