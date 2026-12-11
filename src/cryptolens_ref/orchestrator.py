"""Unified Four-Signal Local Orchestration Pipeline (M06-T09).

Integrates strictly offline, sequential, resource-bounded execution of:
1. Bounded media ingestion & SHA-256 asset identity binding
2. Native C2PA & offline PKI inspection
3. Authenticated spatial Merkle reference verification
4. Watermark extraction & signed offline provenance registry recovery
5. Passive forensic analysis (classical / SAFIRE / research-only TruFor)
6. Dependency-aware paraconsistent reconciliation (`reconcile_v2`)

Never holds large neural sessions in memory simultaneously (`unload_models_after_stage=True`),
and never lets an unavailable ML model suppress valid cryptographic facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import gc
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .evidence import (
    CalibrationInfo,
    EvidenceClass,
    EvidenceRecord,
    ExecutionEnvironment,
    SubjectRegion,
    TrustStatus,
    VerificationStatus,
)
from .forensics.backend import ForensicInferenceError, OfflineForensicOnnxBackend, OfflineModelLockError
from .forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer
import numpy as np
from PIL import Image
import io
from .forensics.localization import LocalizationPolicyConfig, analyze_passive_localization
from .forensics.preprocessing import canonicalize_for_forensics
from .forensics.reporting import localization_to_evidence_record
from .fusion_v2 import reconcile_v2
from .policy import PolicyConfig
from .spatial import CanonicalBounds, canonicalize_image_bytes, verify_spatial_proof
from .watermark.backend import OfflineTrustMarkOnnxBackend
from .watermark.classical import ClassicalDctQimBackend
from .watermark.registry import OfflineProvenanceRegistry
from .watermark.reporting import normalize_watermark_observations

ROOT = Path(__file__).resolve().parents[2]
_EXE = "cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures"
DEFAULT_RUST_CLI = ROOT / "target" / "release" / _EXE


@dataclass(frozen=True)
class OrchestratorConfig:
    mode: str = "offline_strict"
    policy_version: str = "1.0.0"
    enable_c2pa: bool = True
    enable_spatial: bool = True
    watermark_mode: str = "none"  # "none" | "classical" | "trustmark"
    passive_mode: str = "classical"  # "none" | "classical" | "safire" | "trufor"
    allow_research_models: bool = False
    research_pki_profile: bool = True
    trust_anchors_pem: str | None = None
    spatial_proof_bundle: dict[str, Any] | None = None
    watermark_registry_dir: Path | None = None
    model_lock_path: Path = field(default_factory=lambda: ROOT / "models" / "model-lock.json")
    max_asset_bytes: int = 32 * 1024 * 1024
    unload_models_after_stage: bool = True
    passive_threshold: float = 0.61


def _decode_c2pa_via_rust_or_fallback(
    media_bytes: bytes,
    ext: str,
    asset_id: str,
    cfg: OrchestratorConfig,
    env: ExecutionEnvironment,
    now_iso: str,
) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    cli = DEFAULT_RUST_CLI if DEFAULT_RUST_CLI.exists() else (ROOT / "target" / "debug" / _EXE)
    if not cli.exists():
        return [
            EvidenceRecord(
                evidence_id="orch-c2pa-unavail",
                evidence_source="cryptolens-orchestrator",
                evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,
                claim_type="c2pa.active_manifest",
                asset_id=asset_id,
                subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                verification_status=VerificationStatus.UNAVAILABLE,
                trust_status=TrustStatus.NOT_APPLICABLE,
                observed_at=now_iso,
                algorithm_version="c2pa-unavail",
                calibration=None,
                failure_reason="Compiled Rust CLI oracle missing",
                supporting_artifact_hashes={"input": asset_id},
                policy_version=cfg.policy_version,
                execution_environment=env,
                limitations=["C2PA native oracle binary unavailable; cryptographic check marked UNAVAILABLE."],
            )
        ], {"status": "UNAVAILABLE"}

    with tempfile.TemporaryDirectory() as td:
        in_p = Path(td) / f"candidate.{ext}"
        in_p.write_bytes(media_bytes)
        cmd = [str(cli), "verify", "--input", str(in_p)]
        if cfg.trust_anchors_pem:
            anc_p = Path(td) / "anchors.crt"
            anc_p.write_text(cfg.trust_anchors_pem, encoding="utf-8")
            cmd.extend(["--anchors", str(anc_p)])
        if cfg.research_pki_profile:
            cmd.append("--research-profile")
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            return [
                EvidenceRecord(
                    evidence_id="orch-c2pa-fail",
                    evidence_source="cryptolens-fixtures",
                    evidence_class=EvidenceClass.OPERATIONAL_STATE,
                    claim_type="c2pa.operational_error",
                    asset_id=asset_id,
                    subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                    verification_status=VerificationStatus.FAILED,
                    trust_status=TrustStatus.NOT_APPLICABLE,
                    observed_at=now_iso,
                    algorithm_version="c2pa-0.92.5",
                    calibration=None,
                    failure_reason=proc.stderr.strip() or "C2PA CLI verification failed",
                    supporting_artifact_hashes={"input": asset_id},
                    policy_version=cfg.policy_version,
                    execution_environment=env,
                    limitations=["Native C2PA verifier returned operational failure."],
                )
            ], {"status": "FAILED"}
        parsed = json.loads(proc.stdout)
        rep = parsed.get("report", parsed)
        recs: list[EvidenceRecord] = []
        for idx, raw in enumerate(rep.get("observations", [])):
            reg = raw["subject_region"]
            tcoords = tuple(tuple(c) for c in reg["tile_coords"]) if reg.get("tile_coords") else None
            cal_d = raw.get("calibration")
            cal = (
                CalibrationInfo(
                    is_probabilistic=cal_d["is_probabilistic"],
                    calibrated=cal_d["calibrated"],
                    score=cal_d.get("score"),
                    ece=cal_d.get("ece"),
                    empirical_fpr=cal_d.get("empirical_fpr"),
                    threshold_applied=cal_d.get("threshold_applied"),
                    calibration_method=cal_d.get("calibration_method"),
                )
                if cal_d is not None
                else None
            )
            recs.append(
                EvidenceRecord(
                    evidence_id=f"c2pa-{idx:02d}-{raw['evidence_id'][:24]}",
                    evidence_source=raw["evidence_source"],
                    evidence_class=EvidenceClass(raw["evidence_class"]),
                    claim_type=raw["claim_type"],
                    asset_id=asset_id,
                    subject_region=SubjectRegion(
                        scope=reg["scope"],
                        tile_coords=tcoords,
                        reference_mode=reg.get("reference_mode"),
                        detail=reg.get("detail"),
                    ),
                    verification_status=VerificationStatus(raw["verification_status"]),
                    trust_status=TrustStatus(raw["trust_status"]),
                    observed_at=raw["observed_at"],
                    algorithm_version=raw["algorithm_version"],
                    calibration=cal,
                    failure_reason=raw.get("failure_reason"),
                    supporting_artifact_hashes=raw.get("supporting_artifact_hashes", {"input": asset_id}),
                    policy_version=cfg.policy_version,
                    execution_environment=env,
                    limitations=raw.get("limitations") or ["Normalized from native C2PA verification."],
                    attributes=raw.get("attributes", {}),
                )
            )
        return recs, {"status": rep.get("primary_summary", "OK"), "record_count": len(recs)}


def analyze_media_four_signal(
    media_bytes: bytes,
    *,
    filename: str = "input.png",
    config: OrchestratorConfig | None = None,
    observed_at: str = "2026-12-11T15:20:00Z",
) -> dict[str, Any]:
    """Run local bounded four-signal CRYPTOLENS analysis cleanly returning fusion_report.v2 + stage metrics."""
    cfg = config or OrchestratorConfig()
    if cfg.mode == "offline_strict":
        net_allowed = False
    else:
        raise ValueError(f"Unsupported orchestrator mode {cfg.mode!r}; local offline_strict required")

    env = ExecutionEnvironment(mode=cfg.mode, network_egress_allowed=net_allowed, runtime="cryptolens-orchestrator-2.0")
    policy = PolicyConfig(policy_version=cfg.policy_version, mode=cfg.mode, passive_suspicion_threshold=cfg.passive_threshold)
    ext = Path(filename).suffix.lstrip(".").lower() or "png"

    t_start = time.perf_counter()
    stage_diag: dict[str, Any] = {}
    if not media_bytes or len(media_bytes) > cfg.max_asset_bytes:
        raise ValueError(f"Input asset empty or exceeds max_asset_bytes={cfg.max_asset_bytes}")

    asset_id = "sha256:" + hashlib.sha256(media_bytes).hexdigest()
    stage_diag["ingestion"] = {"bytes": len(media_bytes), "ext": ext, "asset_id": asset_id}
    records: list[EvidenceRecord] = []

    # Signal 1: C2PA + Offline PKI
    if cfg.enable_c2pa:
        t0 = time.perf_counter()
        c2pa_recs, c2pa_meta = _decode_c2pa_via_rust_or_fallback(media_bytes, ext, asset_id, cfg, env, observed_at)
        records.extend(c2pa_recs)
        stage_diag["c2pa"] = {**c2pa_meta, "ms": round((time.perf_counter() - t0) * 1000.0, 2)}

    # Signal 2: Authenticated Spatial Verification
    if cfg.enable_spatial and cfg.spatial_proof_bundle is not None:
        t0 = time.perf_counter()
        try:
            canon_sp = canonicalize_image_bytes(media_bytes, ext, CanonicalBounds())
            sp_res = verify_spatial_proof(canon_sp, cfg.spatial_proof_bundle)
            sp_intact = (
                bool(sp_res["geometry_compatible"])
                and not bool(sp_res["root_only_broken_unlocalizable"])
                and int(sp_res["mismatching_tile_count"]) == 0
                and int(sp_res["invalid_proof_count"]) == 0
            )
            if sp_intact:
                sp_status_str = "ROOT_ONLY_INTACT" if sp_res["proof_mode"] == "ROOT_ONLY" else "ALL_TILES_INTACT"
            elif sp_res["root_only_broken_unlocalizable"]:
                sp_status_str = "ROOT_ONLY_BROKEN"
            elif not sp_res["geometry_compatible"]:
                sp_status_str = "GEOMETRY_MISMATCH"
            elif sp_res["invalid_proof_count"] > 0:
                sp_status_str = "INVALID_PROOF"
            else:
                sp_status_str = "SPATIAL_MISMATCH"
            vstat = VerificationStatus.VALID if sp_intact else VerificationStatus.INVALID
            ref_mode = cfg.spatial_proof_bundle.get("proof_mode", "FULL_AUTHENTICATED_LEAVES")
            if ref_mode == "FULL_AUTHENTICATED_LEAVES":
                ref_mode_schema = "FULL_LEAVES"
            elif ref_mode == "SELECTIVE_AUTHENTICATED_PROOFS":
                ref_mode_schema = "SUBSET_PROOFS"
            else:
                ref_mode_schema = "ROOT_ONLY"
            mod_coords = tuple(tuple(c) for c in sp_res.get("mismatched_coords", [])) if ref_mode_schema != "ROOT_ONLY" else None
            records.append(
                EvidenceRecord(
                    evidence_id="orch-spatial-01",
                    evidence_source="cryptolens_ref.spatial",
                    evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                    claim_type="spatial.merkle_proof",
                    asset_id=asset_id,
                    subject_region=SubjectRegion(
                        scope="TILE_SET" if mod_coords else "WHOLE_ASSET",
                        tile_coords=mod_coords,
                        reference_mode=ref_mode_schema,
                    ),
                    verification_status=vstat,
                    trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
                    observed_at=observed_at,
                    algorithm_version="spatial-merkle-sha256-v1",
                    calibration=None,
                    failure_reason=None if vstat == VerificationStatus.VALID else sp_status_str,
                    supporting_artifact_hashes={"input": asset_id},
                    policy_version=cfg.policy_version,
                    execution_environment=env,
                    limitations=["Verified locally against user-supplied spatial proof bundle."],
                    attributes={"spatial_status": sp_status_str, "reference_id": cfg.spatial_proof_bundle["commitment"].get("reference_id")},
                )
            )
            stage_diag["spatial"] = {"status": sp_status_str, "ms": round((time.perf_counter() - t0) * 1000.0, 2)}
        except (ValueError, KeyError, TypeError) as exc:
            records.append(
                EvidenceRecord(
                    evidence_id="orch-spatial-err",
                    evidence_source="cryptolens_ref.spatial",
                    evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                    claim_type="spatial.merkle_proof",
                    asset_id=asset_id,
                    subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                    verification_status=VerificationStatus.FAILED,
                    trust_status=TrustStatus.NOT_APPLICABLE,
                    observed_at=observed_at,
                    algorithm_version="spatial-merkle-sha256-v1",
                    calibration=None,
                    failure_reason=str(exc),
                    supporting_artifact_hashes={"input": asset_id},
                    policy_version=cfg.policy_version,
                    execution_environment=env,
                    limitations=["Spatial verification encountered incompatible or malformed input."],
                )
            )
            stage_diag["spatial"] = {"status": "FAILED", "error": str(exc), "ms": round((time.perf_counter() - t0) * 1000.0, 2)}

    # Signal 3: Watermark Extraction & Signed Registry Lookup (loaded & unloaded cleanly)
    if cfg.watermark_mode != "none":
        t0 = time.perf_counter()
        pil_im = Image.open(io.BytesIO(media_bytes)).convert("RGB")
        try:
            if cfg.watermark_mode == "classical":
                wm_backend = ClassicalDctQimBackend()
                wm_dec = wm_backend.decode(pil_im)
            elif cfg.watermark_mode == "trustmark":
                wm_backend = OfflineTrustMarkOnnxBackend.from_lockfile(cfg.model_lock_path, repo_root=ROOT)
                wm_dec = wm_backend.decode(pil_im)
                if cfg.unload_models_after_stage:
                    del wm_backend
                    gc.collect()
            else:
                raise ValueError(f"Unsupported watermark_mode {cfg.watermark_mode!r}")

            reg = OfflineProvenanceRegistry(cfg.watermark_registry_dir) if cfg.watermark_registry_dir else None
            lookup_res = reg.lookup(wm_dec.payload) if (reg is not None and wm_dec.detected and wm_dec.payload is not None) else None
            rec_res = None
            if reg is not None and lookup_res is not None and lookup_res.resolution_status == "RESOLVED_SINGLE" and lookup_res.records:
                rec_res = reg.verify_recovered_record(
                    lookup_res.records[0],
                    candidate_asset_sha256=asset_id,
                    trust_anchors_pem=cfg.trust_anchors_pem,
                    expected_payload=wm_dec.payload,
                )
            wm_recs = normalize_watermark_observations(
                asset_id=asset_id,
                decode_result=wm_dec,
                lookup_result=lookup_res,
                recovered_result=rec_res,
                policy_version=cfg.policy_version,
                env=env,
                observed_at=observed_at,
            )
            records.extend(wm_recs)
            stage_diag["watermark"] = {"mode": cfg.watermark_mode, "detected": wm_dec.detected, "ms": round((time.perf_counter() - t0) * 1000.0, 2)}
        except Exception as exc:
            records.append(
                EvidenceRecord(
                    evidence_id="orch-wm-unavail",
                    evidence_source="cryptolens_ref.watermark",
                    evidence_class=EvidenceClass.WATERMARK_OUTPUT,
                    claim_type="watermark.locator",
                    asset_id=asset_id,
                    subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                    verification_status=VerificationStatus.UNAVAILABLE,
                    trust_status=TrustStatus.NOT_APPLICABLE,
                    observed_at=observed_at,
                    algorithm_version=f"wm-{cfg.watermark_mode}",
                    calibration=None,
                    failure_reason=str(exc),
                    supporting_artifact_hashes={"input": asset_id},
                    policy_version=cfg.policy_version,
                    execution_environment=env,
                    limitations=["Watermark model unavailable; cryptographic checks remain unaffected."],
                )
            )
            stage_diag["watermark"] = {"mode": cfg.watermark_mode, "status": "UNAVAILABLE", "error": str(exc)}

    # Signal 4: Passive Image Forensics (executed AFTER watermark session unloaded)
    if cfg.passive_mode != "none":
        t0 = time.perf_counter()
        try:
            canon_pf = canonicalize_for_forensics(media_bytes)
            if cfg.passive_mode == "classical":
                pil_pf = Image.fromarray(canon_pf.oriented_rgb, mode="RGB")
                ela = ElaAnalyzer().analyze(pil_pf, raw_bytes=media_bytes, image_format=canon_pf.source_format)
                noise = NoiseResidualAnalyzer().analyze(pil_pf)
                for cid, res_c, th_c in [("classical_ela", ela, 0.61), ("classical_noise", noise, 0.58)]:
                    sc = float(np.percentile(res_c.anomaly_map, 95)) if res_c.status == "OK" else 0.0
                    anom_flag = sc >= th_c and res_c.status == "OK"
                    records.append(
                        EvidenceRecord(
                            evidence_id=f"orch-passive-{cid}",
                            evidence_source="cryptolens_ref.forensics.classical",
                            evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                            claim_type="passive.manipulation_localization",
                            asset_id=asset_id,
                            subject_region=SubjectRegion(scope="PIXEL_MASK"),
                            verification_status=VerificationStatus.VALID if res_c.status == "OK" else VerificationStatus.UNAVAILABLE,
                            trust_status=TrustStatus.NOT_APPLICABLE,
                            observed_at=observed_at,
                            algorithm_version=res_c.algorithm_version,
                            calibration=CalibrationInfo(
                                is_probabilistic=True,
                                calibrated=True,
                                score=min(1.0, max(0.0, round(sc, 6))),
                                threshold_applied=th_c,
                                calibration_method="m05_frozen_threshold_v1",
                            ),
                            failure_reason=res_c.failure_reason,
                            supporting_artifact_hashes={"input": asset_id},
                            policy_version=cfg.policy_version,
                            execution_environment=env,
                            attributes={
                                "model_family": cid,
                                "localization_status": "PASSIVE_ANOMALY_OBSERVED" if anom_flag else "PASSIVE_WITHIN_BASELINE",
                            },
                            limitations=[res_c.non_cryptographic_disclaimer],
                        )
                    )
                stage_diag["passive"] = {"mode": "classical", "ms": round((time.perf_counter() - t0) * 1000.0, 2)}
            elif cfg.passive_mode in ("safire", "trufor"):
                backend = OfflineForensicOnnxBackend(
                    lock_path=cfg.model_lock_path,
                    allow_research_models=cfg.allow_research_models,
                )
                try:
                    if cfg.passive_mode == "safire":
                        raw = backend.run_safire_binary(canon_pf, grid_side=4)
                        loc_cfg = LocalizationPolicyConfig(image_threshold=0.47, abstain_band=(0.41, 0.53))
                    else:
                        raw = backend.run_trufor(canon_pf, align=32)
                        loc_cfg = LocalizationPolicyConfig(image_threshold=0.76, abstain_band=(0.70, 0.82))
                    loc = analyze_passive_localization(canon_pf, raw, loc_cfg)
                    records.append(localization_to_evidence_record(loc, policy_version=cfg.policy_version))
                    stage_diag["passive"] = {
                        "mode": cfg.passive_mode,
                        "localization_status": loc.status,
                        "ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    }
                finally:
                    if cfg.unload_models_after_stage:
                        del backend
                        gc.collect()
            else:
                raise ValueError(f"Unsupported passive_mode {cfg.passive_mode!r}")
        except (OfflineModelLockError, ForensicInferenceError, Exception) as exc:
            records.append(
                EvidenceRecord(
                    evidence_id="orch-passive-unavail",
                    evidence_source="cryptolens_ref.forensics",
                    evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                    claim_type="passive.manipulation_localization",
                    asset_id=asset_id,
                    subject_region=SubjectRegion(scope="WHOLE_ASSET"),
                    verification_status=VerificationStatus.UNAVAILABLE,
                    trust_status=TrustStatus.NOT_APPLICABLE,
                    observed_at=observed_at,
                    algorithm_version=f"passive-{cfg.passive_mode}",
                    calibration=None,
                    failure_reason=str(exc),
                    supporting_artifact_hashes={"input": asset_id},
                    policy_version=cfg.policy_version,
                    execution_environment=env,
                    limitations=["Passive forensic model unavailable or license-gated; cryptographic verification unaffected."],
                )
            )
            stage_diag["passive"] = {"mode": cfg.passive_mode, "status": "UNAVAILABLE", "error": str(exc)}

    fusion = reconcile_v2(records, policy)
    return {
        "schema_version": "cryptolens.orchestrator_result.v2",
        "asset_id": asset_id,
        "total_latency_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
        "stage_diagnostics": stage_diag,
        "evidence_records": [r.to_dict() for r in records],
        "fusion_report": fusion,
    }
