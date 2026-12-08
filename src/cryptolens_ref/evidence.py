"""Typed evidence model enforcing epistemic separation and fail-closed validation."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

ASSET_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ALLOWED_REGION_SCOPES = frozenset({"WHOLE_ASSET", "TILE_SET", "PIXEL_MASK", "METADATA_BOX", "FRAME_RANGE"})
ALLOWED_REF_MODES = frozenset({"FULL_LEAVES", "SUBSET_PROOFS", "ROOT_ONLY"})


class EvidenceClass(str, Enum):
    CRYPTOGRAPHIC_FACT = "CRYPTOGRAPHIC_FACT"
    SIGNER_ASSERTION = "SIGNER_ASSERTION"
    TRUST_POLICY_OBSERVATION = "TRUST_POLICY_OBSERVATION"
    SPATIAL_INTEGRITY_PROOF = "SPATIAL_INTEGRITY_PROOF"
    WATERMARK_OUTPUT = "WATERMARK_OUTPUT"
    PASSIVE_FORENSIC_PREDICTION = "PASSIVE_FORENSIC_PREDICTION"
    OPERATIONAL_STATE = "OPERATIONAL_STATE"


class VerificationStatus(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    ABSENT = "ABSENT"
    INDETERMINATE = "INDETERMINATE"
    UNSUPPORTED = "UNSUPPORTED"
    UNAVAILABLE = "UNAVAILABLE"
    FAILED = "FAILED"


class TrustStatus(str, Enum):
    TRUSTED_VERIFIED = "TRUSTED_VERIFIED"
    TRUSTED_OFFLINE_UNCHECKED = "TRUSTED_OFFLINE_UNCHECKED"
    UNTRUSTED = "UNTRUSTED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    SELF_ASSERTED = "SELF_ASSERTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"


PROBABILISTIC_CLASSES = frozenset({
    EvidenceClass.WATERMARK_OUTPUT,
    EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
})
DETERMINISTIC_CLASSES = frozenset({
    EvidenceClass.CRYPTOGRAPHIC_FACT,
    EvidenceClass.TRUST_POLICY_OBSERVATION,
    EvidenceClass.SPATIAL_INTEGRITY_PROOF,
    EvidenceClass.OPERATIONAL_STATE,
})


def _check_unit_float(name: str, value: float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    f = float(value)
    if not math.isfinite(f) or f < 0.0 or f > 1.0:
        raise ValueError(f"{name} must be finite in [0.0, 1.0], got {value!r}")
    return f


@dataclass(frozen=True)
class SubjectRegion:
    scope: str
    tile_coords: tuple[tuple[int, int], ...] | None = None
    reference_mode: str | None = None
    detail: str | None = None

    def __post_init__(self) -> None:
        if self.scope not in ALLOWED_REGION_SCOPES:
            raise ValueError(f"Unsupported subject region scope: {self.scope!r}")
        if self.reference_mode is not None and self.reference_mode not in ALLOWED_REF_MODES:
            raise ValueError(f"Unsupported spatial reference_mode: {self.reference_mode!r}")
        if self.tile_coords is not None:
            for coord in self.tile_coords:
                if len(coord) != 2 or coord[0] < 0 or coord[1] < 0:
                    raise ValueError(f"Invalid tile coordinate: {coord!r}")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"scope": self.scope}
        if self.tile_coords is not None:
            out["tile_coords"] = [list(c) for c in self.tile_coords]
        if self.reference_mode is not None:
            out["reference_mode"] = self.reference_mode
        if self.detail is not None:
            out["detail"] = self.detail
        return out


@dataclass(frozen=True)
class CalibrationInfo:
    is_probabilistic: bool
    calibrated: bool
    score: float | None = None
    ece: float | None = None
    empirical_fpr: float | None = None
    threshold_applied: float | None = None
    calibration_method: str | None = None

    def __post_init__(self) -> None:
        _check_unit_float("score", self.score)
        _check_unit_float("ece", self.ece)
        _check_unit_float("empirical_fpr", self.empirical_fpr)
        _check_unit_float("threshold_applied", self.threshold_applied)
        if not self.is_probabilistic and self.score is not None:
            raise ValueError("Non-probabilistic CalibrationInfo must not carry a probability score")

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_probabilistic": self.is_probabilistic,
            "calibrated": self.calibrated,
            "score": self.score,
            "ece": self.ece,
            "empirical_fpr": self.empirical_fpr,
            "threshold_applied": self.threshold_applied,
            "calibration_method": self.calibration_method,
        }


@dataclass(frozen=True)
class ExecutionEnvironment:
    mode: str
    network_egress_allowed: bool
    runtime: str

    def __post_init__(self) -> None:
        if self.mode not in ("offline_strict", "cached_trust_bundle", "online_authorized"):
            raise ValueError(f"Invalid execution mode: {self.mode!r}")
        if self.mode == "offline_strict" and self.network_egress_allowed:
            raise ValueError("offline_strict mode cannot allow network egress")
        if not self.runtime.strip():
            raise ValueError("runtime must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "network_egress_allowed": self.network_egress_allowed,
            "runtime": self.runtime,
        }


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    evidence_source: str
    evidence_class: EvidenceClass
    claim_type: str
    asset_id: str
    subject_region: SubjectRegion
    verification_status: VerificationStatus
    trust_status: TrustStatus
    observed_at: str
    algorithm_version: str
    calibration: CalibrationInfo | None
    failure_reason: str | None
    supporting_artifact_hashes: dict[str, str]
    policy_version: str
    execution_environment: ExecutionEnvironment
    limitations: list[str]
    model_version: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.evidence_id or len(self.evidence_id) > 128:
            raise ValueError("evidence_id must be 1..128 chars")
        if not self.evidence_source or len(self.evidence_source) > 128:
            raise ValueError("evidence_source must be 1..128 chars")
        if not self.claim_type or len(self.claim_type) > 128:
            raise ValueError("claim_type must be 1..128 chars")
        if not ASSET_ID_RE.match(self.asset_id):
            raise ValueError(f"asset_id must match sha256:<64 hex>, got {self.asset_id!r}")
        if not self.observed_at or not self.algorithm_version or not self.policy_version:
            raise ValueError("observed_at, algorithm_version, and policy_version are required")
        if not self.limitations or any(not isinstance(x, str) or not x.strip() for x in self.limitations):
            raise ValueError("limitations must be a non-empty list of non-empty strings")
        for k, v in self.supporting_artifact_hashes.items():
            if not isinstance(k, str) or not ASSET_ID_RE.match(v):
                raise ValueError(f"Invalid supporting_artifact_hashes entry {k!r}: {v!r}")
        if self.evidence_class in DETERMINISTIC_CLASSES and self.calibration and self.calibration.is_probabilistic:
            raise ValueError(f"{self.evidence_class.value} cannot carry is_probabilistic=True")
        if self.evidence_class == EvidenceClass.SPATIAL_INTEGRITY_PROOF:
            if self.subject_region.reference_mode == "ROOT_ONLY" and self.subject_region.tile_coords:
                raise ValueError("ROOT_ONLY spatial proof must not report localized tile_coords")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "cryptolens.evidence.v1",
            "evidence_id": self.evidence_id,
            "evidence_source": self.evidence_source,
            "evidence_class": self.evidence_class.value,
            "claim_type": self.claim_type,
            "asset_id": self.asset_id,
            "subject_region": self.subject_region.to_dict(),
            "verification_status": self.verification_status.value,
            "trust_status": self.trust_status.value,
            "observed_at": self.observed_at,
            "algorithm_version": self.algorithm_version,
            "model_version": self.model_version,
            "calibration": self.calibration.to_dict() if self.calibration is not None else None,
            "failure_reason": self.failure_reason,
            "supporting_artifact_hashes": dict(sorted(self.supporting_artifact_hashes.items())),
            "policy_version": self.policy_version,
            "execution_environment": self.execution_environment.to_dict(),
            "attributes": dict(self.attributes),
            "limitations": list(self.limitations),
        }
