"""Mission 06 NEXUS Formal Evidence Fusion v2: Belnap claim states, discrepancy taxonomy v2, and selective abstention."""

from __future__ import annotations

from enum import Enum
from typing import Any

from .dependency_graph import DependencyGraphAnalysis, analyze_evidence_dependencies
from .evidence import EvidenceClass, EvidenceRecord, TrustStatus, VerificationStatus
from .policy import PolicyConfig
from .reconciliation import reconcile


class BelnapState(str, Enum):
    SUPPORTED_ONLY = "SUPPORTED_ONLY"
    OPPOSED_ONLY = "OPPOSED_ONLY"
    BOTH_SUPPORTED_AND_OPPOSED = "BOTH_SUPPORTED_AND_OPPOSED"
    NEITHER = "NEITHER"


class Predicate(str, Enum):
    CURRENT_HARD_BINDING_INTACT = "CURRENT_HARD_BINDING_INTACT"
    HISTORICAL_LINEAGE_INTACT = "HISTORICAL_LINEAGE_INTACT"
    SIGNER_CREDENTIAL_TRUSTED = "SIGNER_CREDENTIAL_TRUSTED"
    DECLARED_ORIGIN_HUMAN_CAPTURE = "DECLARED_ORIGIN_HUMAN_CAPTURE"
    DECLARED_ORIGIN_SYNTHETIC = "DECLARED_ORIGIN_SYNTHETIC"
    SPATIAL_REFERENCE_MATCH = "SPATIAL_REFERENCE_MATCH"
    WATERMARK_LOCATOR_RECOVERED = "WATERMARK_LOCATOR_RECOVERED"
    WATERMARK_REGISTRY_BOUND = "WATERMARK_REGISTRY_BOUND"
    PASSIVE_VISUAL_ANOMALY = "PASSIVE_VISUAL_ANOMALY"
    OPERATIONAL_PIPELINE_HEALTHY = "OPERATIONAL_PIPELINE_HEALTHY"


def _classify_conflict_code(rule_code: str) -> tuple[str, bool]:
    if rule_code.startswith(("CF-01_", "CF-05_", "CF-07_")):
        return "FORMAL_CONTRADICTION", True
    if rule_code.startswith(("CF-03_", "CF-08_")):
        return "SCOPE_DIFFERENCE_NON_CONTRADICTORY", False
    if rule_code.startswith(("CF-02_", "CF-04_", "CF-06_", "CF-09_")):
        return "CROSS_SIGNAL_DISCREPANCY", False
    if rule_code.startswith("OP-"):
        return "OPERATIONAL_INCONSISTENCY", False
    if rule_code.startswith("TP-"):
        return "TRUST_POLICY_VIOLATION", False
    return "CROSS_SIGNAL_DISCREPANCY", False


def _votes_for_record(
    rec: EvidenceRecord,
    policy: PolicyConfig,
) -> list[tuple[Predicate, str, str, str]]:
    """Return list of (predicate, temporal_scope, ep_tier, vote) for record.

    vote in {'SUPPORTS', 'OPPOSES', 'UNAVAILABLE', 'ABSTAINED'}.
    """
    out: list[tuple[Predicate, str, str, str]] = []
    tier = rec.evidence_class.value
    vs = rec.verification_status

    if rec.evidence_class == EvidenceClass.CRYPTOGRAPHIC_FACT:
        if vs == VerificationStatus.VALID:
            v = "SUPPORTS"
        elif vs == VerificationStatus.INVALID:
            v = "OPPOSES"
        else:
            v = "UNAVAILABLE"
        out.append((Predicate.CURRENT_HARD_BINDING_INTACT, "CURRENT_ASSET", tier, v))

    elif rec.evidence_class == EvidenceClass.SIGNER_ASSERTION:
        if rec.claim_type == "c2pa.ingredient_history_validation":
            v = "SUPPORTS" if vs == VerificationStatus.VALID else ("OPPOSES" if vs == VerificationStatus.INVALID else "UNAVAILABLE")
            out.append((Predicate.HISTORICAL_LINEAGE_INTACT, "HISTORICAL_INGREDIENT", tier, v))
        dst = rec.attributes.get("digital_source_type")
        if dst in ("digitalCapture", "human_capture"):
            v = "SUPPORTS" if vs == VerificationStatus.VALID else ("OPPOSES" if vs == VerificationStatus.INVALID else "UNAVAILABLE")
            out.append((Predicate.DECLARED_ORIGIN_HUMAN_CAPTURE, "CREATION_TIME", tier, v))
        elif dst in ("trainedAlgorithmicMedia", "digitalCreation", "algorithmicMedia", "synthetic"):
            v = "SUPPORTS" if vs == VerificationStatus.VALID else "UNAVAILABLE"
            out.append((Predicate.DECLARED_ORIGIN_SYNTHETIC, "CREATION_TIME", tier, v))

    elif rec.evidence_class == EvidenceClass.TRUST_POLICY_OBSERVATION:
        ts = rec.trust_status
        if ts in (TrustStatus.TRUSTED_VERIFIED, TrustStatus.TRUSTED_OFFLINE_UNCHECKED) and vs != VerificationStatus.INVALID:
            v = "SUPPORTS"
        elif ts in (TrustStatus.REVOKED, TrustStatus.EXPIRED, TrustStatus.UNTRUSTED, TrustStatus.SELF_ASSERTED, TrustStatus.UNKNOWN) or vs == VerificationStatus.INVALID:
            v = "OPPOSES"
        else:
            v = "UNAVAILABLE"
        out.append((Predicate.SIGNER_CREDENTIAL_TRUSTED, "OFFLINE_POLICY_TIME", tier, v))

    elif rec.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF:
        if vs == VerificationStatus.VALID:
            v = "SUPPORTS"
        elif vs == VerificationStatus.INVALID:
            v = "OPPOSES"
        else:
            v = "UNAVAILABLE"
        out.append((Predicate.SPATIAL_REFERENCE_MATCH, "CURRENT_ASSET", tier, v))

    elif rec.evidence_class == EvidenceClass.WATERMARK_OUTPUT:
        fpr_ok = True
        cal_ok = True
        if rec.calibration is not None:
            cal_ok = rec.calibration.calibrated
            if rec.calibration.empirical_fpr is not None:
                fpr_ok = rec.calibration.empirical_fpr <= policy.watermark_max_fpr
        if vs == VerificationStatus.VALID and cal_ok and fpr_ok:
            v = "SUPPORTS"
            if rec.attributes.get("watermark_kind") == "ai_generated":
                out.append((Predicate.DECLARED_ORIGIN_HUMAN_CAPTURE, "CREATION_TIME", tier, "OPPOSES"))
        elif vs == VerificationStatus.INDETERMINATE or (vs == VerificationStatus.VALID and not cal_ok):
            v = "ABSTAINED"
        elif vs == VerificationStatus.INVALID:
            v = "OPPOSES"
        else:
            v = "UNAVAILABLE"
        out.append((Predicate.WATERMARK_LOCATOR_RECOVERED, "CURRENT_ASSET", tier, v))

        wstate = rec.attributes.get("watermark_state") or rec.attributes.get("registry_resolution_status")
        if wstate is not None:
            if wstate == "RECOVERED_PROVENANCE_VALIDATED":
                wv = "SUPPORTS"
            elif wstate in ("CURRENT_ASSET_BINDING_MISMATCH", "REGISTRY_INTEGRITY_FAILED", "WATERMARK_PROVENANCE_CONFLICT"):
                wv = "OPPOSES"
            elif wstate == "IDENTIFIER_AMBIGUOUS":
                wv = "ABSTAINED"
            else:
                wv = "UNAVAILABLE"
            out.append((Predicate.WATERMARK_REGISTRY_BOUND, "CURRENT_ASSET", tier, wv))

    elif rec.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION:
        # Strictly confined to PASSIVE_VISUAL_ANOMALY; never directly enters cryptographic predicates.
        if vs == VerificationStatus.INDETERMINATE or (rec.calibration is not None and not rec.calibration.calibrated):
            pv = "ABSTAINED"
        elif vs in (VerificationStatus.UNSUPPORTED, VerificationStatus.UNAVAILABLE, VerificationStatus.FAILED):
            pv = "UNAVAILABLE"
        elif vs == VerificationStatus.INVALID:
            pv = "SUPPORTS"
        elif vs == VerificationStatus.VALID:
            loc_anom = rec.attributes.get("localization_status") == "PASSIVE_ANOMALY_OBSERVED"
            score = rec.calibration.score if rec.calibration else None
            thresh = rec.calibration.threshold_applied if (rec.calibration and rec.calibration.threshold_applied is not None) else policy.passive_suspicion_threshold
            if loc_anom or (score is not None and score >= thresh):
                pv = "SUPPORTS"
            else:
                pv = "OPPOSES"
        else:
            pv = "UNAVAILABLE"
        out.append((Predicate.PASSIVE_VISUAL_ANOMALY, "CURRENT_ASSET", tier, pv))

    elif rec.evidence_class == EvidenceClass.OPERATIONAL_STATE:
        if vs == VerificationStatus.VALID:
            ov = "SUPPORTS"
        elif vs in (VerificationStatus.FAILED, VerificationStatus.UNSUPPORTED):
            ov = "OPPOSES"
        elif vs == VerificationStatus.INDETERMINATE:
            ov = "ABSTAINED"
        else:
            ov = "UNAVAILABLE"
        out.append((Predicate.OPERATIONAL_PIPELINE_HEALTHY, "CURRENT_ASSET", tier, ov))

    return out


def _evaluate_belnap_claims(
    ordered: list[EvidenceRecord],
    policy: PolicyConfig,
    dg: DependencyGraphAnalysis,
) -> list[dict[str, Any]]:
    asset_id = ordered[0].asset_id
    buckets: dict[tuple[Predicate, str, str, str], list[tuple[EvidenceRecord, str]]] = {}

    for rec in ordered:
        ref_id = rec.attributes.get("reference_asset_sha256") or rec.attributes.get("reference_id")
        ref_val = str(ref_id) if isinstance(ref_id, str) and ref_id.strip() else None
        for pred, tscope, _tier, vote in _votes_for_record(rec, policy):
            key = (pred, tscope, rec.subject_region.scope)
            buckets.setdefault(key, []).append((rec, vote, ref_val))

    if (Predicate.CURRENT_HARD_BINDING_INTACT, "CURRENT_ASSET", "WHOLE_ASSET") not in buckets:
        buckets[(Predicate.CURRENT_HARD_BINDING_INTACT, "CURRENT_ASSET", "WHOLE_ASSET")] = []

    claim_states: list[dict[str, Any]] = []
    for idx, ((pred, tscope, sscope), items) in enumerate(sorted(buckets.items(), key=lambda kv: (kv[0][0].value, kv[0][1], kv[0][2])), start=1):
        sup_groups: set[str] = set()
        opp_groups: set[str] = set()
        raw_sup = 0
        raw_opp = 0
        unavail = 0
        abstained = 0
        eids: list[str] = []
        groups_used: set[str] = set()
        tiers: set[str] = set()
        lims: list[str] = []
        refs: list[str] = []

        for rec, vote, ref_val in items:
            eids.append(rec.evidence_id)
            tiers.add(rec.evidence_class.value)
            if ref_val and ref_val not in refs:
                refs.append(ref_val)
            gid = dg.independence_group_by_id.get(rec.evidence_id, f"singleton:{rec.evidence_id}")
            groups_used.add(gid)
            for l in rec.limitations:
                if l not in lims:
                    lims.append(l)
            if vote == "SUPPORTS":
                raw_sup += 1
                sup_groups.add(gid)
            elif vote == "OPPOSES":
                raw_opp += 1
                opp_groups.add(gid)
            elif vote == "ABSTAINED":
                abstained += 1
            else:
                unavail += 1

        if sup_groups and opp_groups:
            bstate = BelnapState.BOTH_SUPPORTED_AND_OPPOSED
        elif sup_groups:
            bstate = BelnapState.SUPPORTED_ONLY
        elif opp_groups:
            bstate = BelnapState.OPPOSED_ONLY
        else:
            bstate = BelnapState.NEITHER

        if not lims:
            lims.append("No observations recorded for this proposition scope.")

        claim_states.append(
            {
                "claim_id": f"clm-{idx:03d}-{pred.value.lower()}",
                "predicate": pred.value,
                "subject_id": asset_id,
                "asset_id": asset_id,
                "reference_id": refs[0] if len(refs) == 1 else (",".join(sorted(refs)) if refs else None),
                "temporal_scope": tscope,
                "spatial_scope": sscope,
                "epistemic_tier": "+".join(sorted(tiers)) if tiers else "NONE",
                "belnap_state": bstate.value,
                "independent_support_count": len(sup_groups),
                "independent_oppose_count": len(opp_groups),
                "raw_support_count": raw_sup,
                "raw_oppose_count": raw_opp,
                "unavailable_count": unavail,
                "abstained_count": abstained,
                "source_evidence_ids": sorted(eids),
                "independence_groups": sorted(groups_used),
                "limitations": lims,
            }
        )
    return claim_states


def reconcile_v2(records: list[EvidenceRecord], policy: PolicyConfig) -> dict[str, Any]:
    """Dependency-aware, Belnap-inspired paraconsistent v2 reconciliation wrapping v1 oracle."""
    v1 = reconcile(records, policy)
    ordered = sorted(records, key=lambda r: r.evidence_id)
    dg = analyze_evidence_dependencies(ordered)
    claims = _evaluate_belnap_claims(ordered, policy, dg)

    discrepancies: list[dict[str, Any]] = []
    for cf in v1["conflicts"]:
        dclass, is_contra = _classify_conflict_code(cf["conflict_code"])
        discrepancies.append(
            {
                "rule_code": cf["conflict_code"],
                "discrepancy_class": dclass,
                "severity": cf["severity"],
                "is_logical_contradiction": is_contra,
                "involved_evidence_ids": list(cf["evidence_ids"]),
                "explanation": cf["explanation"],
            }
        )

    if dg.cycle_detected or dg.missing_dependency_ids or dg.invalid_dependency_ids:
        discrepancies.append(
            {
                "rule_code": "OP-01_CYCLIC_OR_MISSING_DEPENDENCY",
                "discrepancy_class": "OPERATIONAL_INCONSISTENCY",
                "severity": "HIGH",
                "is_logical_contradiction": False,
                "involved_evidence_ids": [r.evidence_id for r in ordered],
                "explanation": (
                    f"Dependency graph anomaly detected (cycle={dg.cycle_detected}, "
                    f"missing={dg.missing_dependency_ids}, invalid={dg.invalid_dependency_ids})."
                ),
            }
        )

    axes = v1["axes"]
    if axes["provenance_status"] == "VERIFIED_BINDING" and axes["signer_trust"] in ("UNTRUSTED_SIGNER", "REVOKED_SIGNER", "EXPIRED_WITHOUT_TSA"):
        discrepancies.append(
            {
                "rule_code": "TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH",
                "discrepancy_class": "TRUST_POLICY_VIOLATION",
                "severity": "HIGH",
                "is_logical_contradiction": False,
                "involved_evidence_ids": [
                    r.evidence_id
                    for r in ordered
                    if r.evidence_class in (EvidenceClass.CRYPTOGRAPHIC_FACT, EvidenceClass.TRUST_POLICY_OBSERVATION)
                ],
                "explanation": f"Signature mathematics succeeded while signer trust resolved to {axes['signer_trust']}.",
            }
        )

    # Selective prediction & asymmetric abstention (M06-T08)
    violations: list[str] = []
    if axes["content_integrity"] == "HARD_BINDING_BROKEN" or axes["provenance_status"] in ("INVALID_BINDING", "MALFORMED_MANIFEST"):
        violations.append("HARD_BINDING_BROKEN")
    if axes["signer_trust"] == "REVOKED_SIGNER":
        violations.append("REVOKED_SIGNER")
    if axes["spatial_proof"] in ("SPATIAL_VIOLATION_LOCALIZED", "ROOT_ONLY_BROKEN_UNLOCALIZABLE"):
        violations.append(axes["spatial_proof"])
    if any(d["is_logical_contradiction"] for d in discrepancies):
        violations.extend(sorted(d["rule_code"] for d in discrepancies if d["is_logical_contradiction"]))

    abst_reasons: list[str] = []
    if dg.cycle_detected or dg.missing_dependency_ids or dg.invalid_dependency_ids:
        abst_reasons.append("DEPENDENCY_GRAPH_ANOMALY")
    passive_abstained = (
        axes["forensic_suspicion"] == "DEGRADED_OR_OOD_ABSTAINED"
        or any(
            c["predicate"] == Predicate.PASSIVE_VISUAL_ANOMALY.value and c["abstained_count"] > 0 and c["independent_support_count"] == 0 and c["independent_oppose_count"] == 0
            for c in claims
        )
    )
    if passive_abstained and axes["provenance_status"] in ("NO_PROVENANCE", "UNAVAILABLE") and axes["spatial_proof"] == "NOT_AVAILABLE":
        abst_reasons.append("PASSIVE_ABSTAINED_OR_UNRELIABLE")
    if (
        axes["provenance_status"] in ("NO_PROVENANCE", "UNAVAILABLE", "UNSUPPORTED")
        and axes["spatial_proof"] in ("NOT_AVAILABLE", "PROOF_MISSING_OR_MALFORMED")
        and axes["watermark_evidence"] == "WATERMARK_UNSUPPORTED_OR_NOT_RUN"
        and axes["forensic_suspicion"] in ("NOT_RUN", "DEGRADED_OR_OOD_ABSTAINED")
        and not abst_reasons
    ):
        abst_reasons.append("INSUFFICIENT_INDEPENDENT_EVIDENCE")
    if any(
        r.evidence_class == EvidenceClass.WATERMARK_OUTPUT
        and r.attributes.get("watermark_state") == "IDENTIFIER_AMBIGUOUS"
        for r in ordered
    ) and axes["provenance_status"] == "NO_PROVENANCE" and axes["spatial_proof"] == "NOT_AVAILABLE":
        abst_reasons.append("UNRESOLVED_AMBIGUOUS_WATERMARK_IDENTIFIER")

    # Critical M06-T08 guard: Abstention MUST NEVER conceal established cryptographic, trust, or formal conflict violations!
    if violations:
        abst_triggered = False
        if "INVALID_PROVENANCE" in v1["summary_labels"] or "HARD_BINDING_BROKEN" in violations or "REVOKED_SIGNER" in violations:
            decision = "INVALID_PROVENANCE"
        elif any(d["is_logical_contradiction"] for d in discrepancies):
            decision = "CONFLICTING_EVIDENCE"
        elif axes["spatial_proof"] in ("SPATIAL_VIOLATION_LOCALIZED", "ROOT_ONLY_BROKEN_UNLOCALIZABLE"):
            decision = "SPATIAL_INTEGRITY_VIOLATION"
        else:
            decision = "CONFLICTING_EVIDENCE"
    elif axes["signer_trust"] in ("UNTRUSTED_SIGNER", "EXPIRED_WITHOUT_TSA") or "UNTRUSTED_SIGNER" in v1["summary_labels"]:
        abst_triggered = False
        decision = "UNTRUSTED_SIGNER"
    elif abst_reasons or v1["abstention"]["abstained"]:
        abst_triggered = True
        if v1["abstention"]["abstained"] and not abst_reasons:
            abst_reasons.append("UPSTREAM_POLICY_ABSTENTION")
        decision = "ABSTAIN"
    elif axes["provenance_status"] == "VERIFIED_BINDING" and axes["signer_trust"] in ("TRUSTED_REVOCATION_CHECKED", "TRUSTED_OFFLINE_UNCHECKED"):
        abst_triggered = False
        decision = "VERIFIED_PROVENANCE"
    elif any(d["discrepancy_class"] in ("FORMAL_CONTRADICTION", "CROSS_SIGNAL_DISCREPANCY") for d in discrepancies):
        abst_triggered = False
        decision = "CONFLICTING_EVIDENCE"
    elif axes["forensic_suspicion"] == "ELEVATED_ANOMALY_CALIBRATED":
        abst_triggered = False
        decision = "MANIPULATION_SUSPECTED"
    else:
        abst_triggered = False
        decision = "LOW_ANOMALY_NO_PROVENANCE"

    return {
        "schema_version": "cryptolens.fusion_report.v2",
        "policy_version": policy.policy_version,
        "asset_id": v1["asset_id"],
        "dependency_graph": dg.to_dict(),
        "claim_states": claims,
        "discrepancies": discrepancies,
        "selective_decision": {
            "decision": decision,
            "coverage_eligible": not abst_triggered,
            "abstention_triggered": abst_triggered,
            "abstention_reasons": sorted(set(abst_reasons)),
            "established_integrity_violations_preserved": sorted(set(violations)),
        },
        "v1_compatibility_report": v1,
    }
