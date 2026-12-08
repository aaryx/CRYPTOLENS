"""PKI and offline revocation trust-policy evaluation."""

from __future__ import annotations

from .evidence import EvidenceClass, EvidenceRecord, TrustStatus, VerificationStatus
from .policy import PolicyConfig


def evaluate_signer_trust(records: list[EvidenceRecord], provenance_status: str, policy: PolicyConfig) -> str:
    """Separate mathematical signature validity from signer trust and offline revocation limits."""
    if provenance_status in ("NO_PROVENANCE", "UNSUPPORTED", "UNAVAILABLE", "MALFORMED_MANIFEST"):
        return "NOT_APPLICABLE"

    trust_obs = [r for r in records if r.evidence_class == EvidenceClass.TRUST_POLICY_OBSERVATION]
    if not trust_obs:
        return "UNTRUSTED_SIGNER"

    trust_states = {r.trust_status for r in trust_obs}
    if TrustStatus.REVOKED in trust_states:
        return "REVOKED_SIGNER"
    if TrustStatus.EXPIRED in trust_states:
        return "EXPIRED_WITHOUT_TSA"
    if TrustStatus.UNTRUSTED in trust_states or TrustStatus.UNKNOWN in trust_states:
        return "UNTRUSTED_SIGNER"
    if TrustStatus.TRUSTED_OFFLINE_UNCHECKED in trust_states or any(
        r.execution_environment.mode == "offline_strict" and r.verification_status == VerificationStatus.INDETERMINATE
        for r in trust_obs
    ):
        return "TRUSTED_OFFLINE_UNCHECKED"
    if TrustStatus.TRUSTED_VERIFIED in trust_states and all(
        r.verification_status == VerificationStatus.VALID for r in trust_obs
    ):
        if policy.mode == "offline_strict" and policy.require_revocation_check_for_full_trust:
            # If any trust record lacked stapled revocation evidence, do not upgrade
            if any(r.attributes.get("revocation_checked") is not True for r in trust_obs):
                return "TRUSTED_OFFLINE_UNCHECKED"
        return "TRUSTED_REVOCATION_CHECKED"
    return "UNTRUSTED_SIGNER"
