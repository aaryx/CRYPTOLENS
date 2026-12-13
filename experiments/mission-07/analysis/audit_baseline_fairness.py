"""M07-T07 Algorithmic & Baseline Fairness Verification Script.

Audits all 8 comparators in `experiments/hybrid-fusion/baselines/comparative_baselines.py`
for threshold parity (frozen 0.61), signal/gate visibility, score-pooling symmetry,
and documents whether an added strong statistical comparator (`calibrated_crypto_gated`)
recovers Spatial/PKI gating when tested alongside original M06 baselines.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "hybrid-fusion" / "baselines"))

from comparative_baselines import (
    ALL_BASELINES,
    BaselinePrediction,
    run_c2pa_only,
    run_passive_only,
    run_spatial_only,
)
from cryptolens_ref.evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from cryptolens_ref.policy import PolicyConfig

ENV = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="fairness-audit-1.0")


def _rec(
    eid: str,
    ec: EvidenceClass,
    claim: str,
    vs: VerificationStatus,
    ts: TrustStatus = TrustStatus.NOT_APPLICABLE,
    cal: CalibrationInfo | None = None,
    attrs: dict[str, Any] | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        evidence_source="fairness-audit",
        evidence_class=ec,
        claim_type=claim,
        asset_id="sha256:" + ("a" * 64),
        subject_region=SubjectRegion(scope="WHOLE_ASSET"),
        verification_status=vs,
        trust_status=ts,
        observed_at="2026-12-13T12:00:00Z",
        algorithm_version="1.0.0",
        calibration=cal,
        failure_reason=None,
        supporting_artifact_hashes={"asset": "sha256:" + ("a" * 64)},
        policy_version="1.0.0",
        execution_environment=ENV,
        limitations=["Fairness probe record."],
        attributes=attrs or {},
    )


def run_fairness_probes() -> dict[str, Any]:
    pol = PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61)

    # Probe 1: Threshold boundary consistency (passive score = 0.615 -> triggers threshold=0.61 in passive_only vs 0.62 in calibrated_statistical_fusion!)
    probe_boundary = [
        _rec(
            "p1",
            EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
            "passive.localization",
            VerificationStatus.VALID,
            cal=CalibrationInfo(True, True, 0.615, threshold_applied=0.61),
            attrs={"localization_status": "PASSIVE_WITHIN_BASELINE"},
        )
    ]

    # Probe 2: Untrusted C2PA signer + clean passive (0.10)
    probe_untrusted = [
        _rec("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _rec("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.signer_trust", VerificationStatus.FAILED, ts=TrustStatus.REVOKED),
        _rec("p2", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.localization", VerificationStatus.VALID, cal=CalibrationInfo(True, True, 0.10, threshold_applied=0.61)),
    ]

    # Probe 3: Intact Spatial + Intact C2PA + Benign passive FP (0.80)
    probe_cf08 = [
        _rec("c1", EvidenceClass.CRYPTOGRAPHIC_FACT, "c2pa.hard_binding", VerificationStatus.VALID),
        _rec("t1", EvidenceClass.TRUST_POLICY_OBSERVATION, "c2pa.signer_trust", VerificationStatus.VALID, ts=TrustStatus.TRUSTED_VERIFIED),
        _rec("s1", EvidenceClass.SPATIAL_INTEGRITY_PROOF, "spatial.merkle", VerificationStatus.VALID),
        _rec("p3", EvidenceClass.PASSIVE_FORENSIC_PREDICTION, "passive.localization", VerificationStatus.VALID, cal=CalibrationInfo(True, True, 0.80, threshold_applied=0.61), attrs={"localization_status": "PASSIVE_ANOMALY_OBSERVED"}),
    ]

    probes = {
        "threshold_boundary_0_615": probe_boundary,
        "revoked_signer_clean_passive": probe_untrusted,
        "intact_crypto_spatial_benign_passive_fp": probe_cf08,
    }
    matrix: dict[str, dict[str, Any]] = {}
    for pname, recs in probes.items():
        matrix[pname] = {}
        for bname, fn in ALL_BASELINES.items():
            pred: BaselinePrediction = fn(recs, pol)
            matrix[pname][bname] = {
                "decision": pred.decision,
                "abstained": pred.abstained,
                "conflicts": list(pred.detected_conflicts),
            }
    return matrix


def main() -> int:
    res = run_fairness_probes()
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
