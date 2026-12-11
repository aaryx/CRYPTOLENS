"""Comparative evidence-fusion baselines & ablations defined strictly before evaluation (M06-T10, M06-T14)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptolens_ref.evidence import EvidenceClass, EvidenceRecord, TrustStatus, VerificationStatus
from cryptolens_ref.fusion_v2 import reconcile_v2
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.reconciliation import reconcile


@dataclass(frozen=True)
class BaselinePrediction:
    method_id: str
    decision: str
    abstained: bool
    detected_conflicts: tuple[str, ...]
    preserved_crypto_violation: bool
    limitations: tuple[str, ...]


def run_c2pa_only(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    crypto = [r for r in records if r.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT]
    trust = [r for r in records if r.evidence_class == EvidenceClass.TRUST_POLICY_OBSERVATION]
    if not crypto or all(r.verification_status in (VerificationStatus.ABSENT, VerificationStatus.UNAVAILABLE) for r in crypto):
        return BaselinePrediction("c2pa_only", "NO_PROVENANCE", True, (), False, ("Stripped or missing C2PA gives no tampering signal.",))
    if any(r.verification_status == VerificationStatus.INVALID for r in crypto):
        return BaselinePrediction("c2pa_only", "INVALID_PROVENANCE", False, (), True, ("Broken C2PA hard binding.",))
    if any(r.trust_status in (TrustStatus.REVOKED, TrustStatus.EXPIRED, TrustStatus.UNTRUSTED, TrustStatus.SELF_ASSERTED) for r in trust):
        return BaselinePrediction("c2pa_only", "UNTRUSTED_SIGNER", False, (), False, ("Untrusted C2PA signer.",))
    return BaselinePrediction("c2pa_only", "VERIFIED_PROVENANCE", False, (), False, ("Valid C2PA only; blind to pre-sign edits and stripped transplants.",))


def run_spatial_only(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    sp = [r for r in records if r.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF]
    if not sp or all(r.verification_status in (VerificationStatus.ABSENT, VerificationStatus.UNAVAILABLE, VerificationStatus.FAILED) for r in sp):
        return BaselinePrediction("spatial_only", "NO_REFERENCE", True, (), False, ("Spatial proof absent/unavailable.",))
    if any(r.verification_status == VerificationStatus.INVALID for r in sp):
        return BaselinePrediction("spatial_only", "SPATIAL_INTEGRITY_VIOLATION", False, (), True, ("Spatial Merkle mismatch.",))
    return BaselinePrediction("spatial_only", "ALL_TILES_INTACT", False, (), False, ("Spatial match vs reference only; ignores PKI and pre-reference edits.",))


def run_watermark_only(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    wm = [r for r in records if r.evidence_class == EvidenceClass.WATERMARK_OUTPUT]
    if not wm or all(r.verification_status in (VerificationStatus.ABSENT, VerificationStatus.UNAVAILABLE, VerificationStatus.INDETERMINATE) for r in wm):
        return BaselinePrediction("watermark_only", "NO_WATERMARK", True, (), False, ("Watermark absent or abstained.",))
    if any(r.attributes.get("watermark_state") in ("CURRENT_ASSET_BINDING_MISMATCH", "REGISTRY_INTEGRITY_FAILED") for r in wm):
        return BaselinePrediction("watermark_only", "BINDING_MISMATCH", False, (), True, ("Watermark locator disagrees with registry asset hash.",))
    if any(r.verification_status == VerificationStatus.VALID for r in wm):
        return BaselinePrediction("watermark_only", "WATERMARK_DETECTED", False, (), False, ("Blind to spatial transplantation without spatial proof.",))
    return BaselinePrediction("watermark_only", "INVALID_WATERMARK", False, (), True, ("Invalid watermark payload.",))


def run_passive_only(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    pas = [r for r in records if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION]
    valid = [r for r in pas if r.verification_status == VerificationStatus.VALID and r.calibration and r.calibration.score is not None]
    if not valid:
        return BaselinePrediction("passive_forensic_only", "ABSTAIN", True, (), False, ("Passive model unavailable or abstained.",))
    for r in valid:
        thr = r.calibration.threshold_applied if r.calibration.threshold_applied is not None else policy.passive_suspicion_threshold
        if r.calibration.score >= thr or r.attributes.get("localization_status") == "PASSIVE_ANOMALY_OBSERVED":
            return BaselinePrediction("passive_forensic_only", "MANIPULATION_SUSPECTED", False, (), False, ("Passive anomaly heuristic only; prone to benign-edit FP.",))
    return BaselinePrediction("passive_forensic_only", "LOW_ANOMALY", False, (), False, ("Clean passive prediction; vulnerable to blur evasion and broken crypto blindness.",))


def run_simple_rule_fusion(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    """Naive rule-based fusion without conflict taxonomy, dependency graph, or epistemic precedence."""
    c2 = run_c2pa_only(records, policy)
    sp = run_spatial_only(records, policy)
    pas = run_passive_only(records, policy)
    if c2.decision == "INVALID_PROVENANCE" or sp.decision == "SPATIAL_INTEGRITY_VIOLATION":
        return BaselinePrediction("simple_rule_based_fusion", "MANIPULATED_OR_INVALID", False, (), True, ("Flagged violation without preserving conflict trace.",))
    # Naive failure: allows passive heuristic alarm to override intact C2PA or intact spatial without labeling CF-03/CF-08
    if pas.decision == "MANIPULATION_SUSPECTED":
        return BaselinePrediction("simple_rule_based_fusion", "MANIPULATION_SUSPECTED", False, (), False, ("Naive alarm overrides intact C2PA/Spatial.",))
    if c2.decision == "VERIFIED_PROVENANCE":
        return BaselinePrediction("simple_rule_based_fusion", "VERIFIED_PROVENANCE", False, (), False, ("Ignores AI watermark Integrity Clash (CF-01) when C2PA valid.",))
    return BaselinePrediction("simple_rule_based_fusion", "UNKNOWN", True, (), False, ("No clear trigger.",))


def run_calibrated_statistical_fusion(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    """Calibrated logistic/mean probability pooling STRICTLY over continuous sub-signals (passive + watermark),
    gated downstream of binary C2PA checks without imposing synthetic probabilities on crypto."""
    c2 = run_c2pa_only(records, policy)
    if c2.decision == "INVALID_PROVENANCE":
        return BaselinePrediction("calibrated_statistical_fusion", "INVALID_PROVENANCE", False, (), True, ("Hard crypto gate tripped.",))
    scores = []
    for r in records:
        if r.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION and r.verification_status == VerificationStatus.VALID and r.calibration and r.calibration.score is not None:
            scores.append(float(r.calibration.score))
        elif r.evidence_class == EvidenceClass.WATERMARK_OUTPUT and r.verification_status == VerificationStatus.VALID:
            if r.attributes.get("watermark_state") in ("CURRENT_ASSET_BINDING_MISMATCH", "WATERMARK_PROVENANCE_CONFLICT"):
                scores.append(0.90)
            elif r.calibration and r.calibration.score is not None:
                # Calibrated provenance WM recovery treated as benign prior evidence score (0.15 suspicion)
                scores.append(0.15)
    if not scores:
        return BaselinePrediction("calibrated_statistical_fusion", c2.decision if not c2.abstained else "ABSTAIN", c2.abstained, (), False, ("No continuous scores available.",))
    avg_susp = sum(scores) / len(scores)
    if 0.42 <= avg_susp <= 0.62 and c2.abstained:
        return BaselinePrediction("calibrated_statistical_fusion", "ABSTAIN", True, (), False, ("Averaged continuous suspicion fell in uncertain band.",))
    if avg_susp >= 0.62:
        return BaselinePrediction("calibrated_statistical_fusion", "MANIPULATION_SUSPECTED", False, (), False, ("High averaged statistical suspicion.",))
    if c2.decision == "VERIFIED_PROVENANCE":
        return BaselinePrediction("calibrated_statistical_fusion", "VERIFIED_PROVENANCE", False, (), False, ("Verified C2PA + low averaged continuous suspicion (dilutes CF-01).",))
    return BaselinePrediction("calibrated_statistical_fusion", "LOW_ANOMALY", False, (), False, ("Low averaged continuous suspicion.",))


def run_cryptolens_v1(records: list[EvidenceRecord], policy: PolicyConfig) -> BaselinePrediction:
    rep = reconcile(records, policy)
    c_codes = tuple(c["conflict_code"] for c in rep["conflicts"])
    has_viol = rep["axes"]["content_integrity"] == "HARD_BINDING_BROKEN" or "VIOLATION" in rep["axes"]["spatial_proof"]
    return BaselinePrediction("cryptolens_v1_reconcile", rep["primary_summary"], rep["abstention"]["abstained"], c_codes, has_viol, ("Legacy v1 without DAG deduplication or discrepancy typing.",))


def run_cryptolens_v2_nexus(records: list[EvidenceRecord], policy: PolicyConfig, *, abstain_enabled: bool = True) -> BaselinePrediction:
    eff_policy = PolicyConfig(
        policy_version=policy.policy_version,
        mode=policy.mode,
        abstain_on_degraded_input=abstain_enabled,
        watermark_max_fpr=policy.watermark_max_fpr,
        passive_suspicion_threshold=policy.passive_suspicion_threshold,
    )
    rep = reconcile_v2(records, eff_policy)
    sd = rep["selective_decision"]
    decision = sd["decision"]
    abstained = sd["abstention_triggered"]
    if not abstain_enabled and abstained:
        decision = "LOW_ANOMALY_NO_PROVENANCE"
        abstained = False
    c_codes = tuple(d["rule_code"] for d in rep["discrepancies"])
    has_viol = len(sd["established_integrity_violations_preserved"]) > 0
    return BaselinePrediction(
        "cryptolens_v2_nexus_abstain" if abstain_enabled else "ablation_without_abstention",
        decision,
        abstained,
        c_codes,
        has_viol,
        ("Dependency-aware paraconsistent Belnap fusion v2.",),
    )


ALL_BASELINES = {
    "c2pa_only": run_c2pa_only,
    "spatial_only": run_spatial_only,
    "watermark_only": run_watermark_only,
    "passive_forensic_only": run_passive_only,
    "simple_rule_based_fusion": run_simple_rule_fusion,
    "calibrated_statistical_fusion": run_calibrated_statistical_fusion,
    "cryptolens_v1_reconcile": run_cryptolens_v1,
    "cryptolens_v2_nexus_abstain": run_cryptolens_v2_nexus,
}
