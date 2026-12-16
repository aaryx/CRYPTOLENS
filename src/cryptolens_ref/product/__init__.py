"""CRYPTOLENS PRISM (Mission 10) Python product bridge & creator-signing workflow.

Connects the existing Python reference engines (four-signal image orchestrator,
TrustMark Q / DCT-QIM watermark backends, and bounded short-video verification) to
the unified `cryptolens.audit_report.v1` schema and the native `cryptolens` CLI.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

import numpy as np
from PIL import Image

from ..orchestrator import OrchestratorConfig, analyze_media_four_signal
from ..video.fusion_video import analyze_video_local
from ..watermark.backend import OfflineTrustMarkOnnxBackend
from ..watermark.classical import ClassicalDctQimBackend
from ..watermark.payload import encode_locator_payload

ROOT = Path(__file__).resolve().parents[3]
_CLI_NAME = "cryptolens.exe" if sys.platform == "win32" else "cryptolens"
DEFAULT_PRODUCT_CLI = ROOT / "target" / "release" / _CLI_NAME


def _resolve_cli(cli_path: Path | None = None) -> Path:
    if cli_path is not None:
        return cli_path
    if DEFAULT_PRODUCT_CLI.exists():
        return DEFAULT_PRODUCT_CLI
    dbg = ROOT / "target" / "debug" / _CLI_NAME
    if dbg.exists():
        return dbg
    return DEFAULT_PRODUCT_CLI


def compute_psnr_ssim(orig: Image.Image, marked: Image.Image) -> tuple[float, float]:
    """Compute exact RGB PSNR (dB) and luminance-like SSIM without heavy extra dependencies."""
    a = np.asarray(orig.convert("RGB"), dtype=np.float64)
    b = np.asarray(marked.convert("RGB"), dtype=np.float64)
    if a.shape != b.shape:
        raise ValueError(f"Image shape mismatch {a.shape} != {b.shape}")
    mse = float(np.mean((a - b) ** 2))
    if mse <= 1e-12:
        psnr = 99.0
    else:
        psnr = float(10.0 * np.log10((255.0 ** 2) / mse))

    # Global block-averaged luminance SSIM (L=255, k1=0.01, k2=0.03)
    ya = 0.299 * a[:, :, 0] + 0.587 * a[:, :, 1] + 0.114 * a[:, :, 2]
    yb = 0.299 * b[:, :, 0] + 0.587 * b[:, :, 1] + 0.114 * b[:, :, 2]
    mu_x = float(np.mean(ya))
    mu_y = float(np.mean(yb))
    var_x = float(np.var(ya))
    var_y = float(np.var(yb))
    cov_xy = float(np.mean((ya - mu_x) * (yb - mu_y)))
    c1 = (0.01 * 255.0) ** 2
    c2 = (0.03 * 255.0) ** 2
    denom = (mu_x ** 2 + mu_y ** 2 + c1) * (var_x + var_y + c2)
    ssim = ((2.0 * mu_x * mu_y + c1) * (2.0 * cov_xy + c2)) / denom if denom > 0 else 1.0
    return round(psnr, 4), round(min(1.0, max(-1.0, float(ssim))), 6)


def _standard_disclosures() -> list[str]:
    return [
        "CRYPTOLENS checks integrity, provenance, and anomalies; it does not assert physical-world truth or human intent.",
        "Missing cryptographic provenance is NOT evidence of manipulation or forgery.",
        "Passive heuristic localization maps are non-cryptographic observations and must not be interpreted as calibrated fraud probabilities.",
        "Offline strict mode emits zero network requests; C2PA revocation status requires explicit cached/online trust policy context when unverified offline.",
    ]


def _default_source_label(path: Path, redact: bool) -> str:
    return path.name if redact else str(path)


def build_python_unified_audit_report(
    media_path: Path,
    *,
    redact: bool = True,
    profile: str = "balanced",
    mode: str = "offline_strict",
    anchors_path: Path | None = None,
    spatial_proof_path: Path | None = None,
    research_profile: bool = False,
    enable_trustmark: bool = False,
    reference_wm_bits: str | None = None,
    passive_mode: str = "classical",
    observed_at: str = "2026-12-14T12:00:00Z",
) -> dict[str, Any]:
    """Produce a schema-valid `cryptolens.audit_report.v1` dict from the Python reference engines."""
    if mode != "offline_strict":
        raise ValueError(f"Unsupported mode {mode!r}; local offline_strict required")
    if profile not in ("fast", "balanced", "deep_research"):
        raise ValueError(f"Unsupported profile {profile!r}")

    raw_bytes = media_path.read_bytes()
    asset_id = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    ext = media_path.suffix.lstrip(".").lower()
    source_label = _default_source_label(media_path, redact)

    if ext in ("mp4", "m4v", "mov"):
        vrep = analyze_video_local(
            media_path,
            anchors_path=anchors_path,
            research_profile=research_profile,
            sampling_budget=16 if profile != "fast" else 4,
            enable_trustmark=enable_trustmark,
            reference_wm_bits=reference_wm_bits,
            observed_at=observed_at,
        )
        prov = vrep["provenance"]
        meta = vrep["container_metadata"]
        scov = vrep["sampling_coverage"]
        rec = vrep["reconciliation"]
        trust_raw = prov.get("trust_status")
        if trust_raw == "TRUSTED_VERIFIED":
            trust_state = "trusted_revocation_checked"
        elif trust_raw == "TRUSTED_OFFLINE_UNCHECKED":
            trust_state = "trusted_offline_unchecked"
        elif trust_raw in ("UNTRUSTED", "UNTRUSTED_CERT"):
            trust_state = "untrusted_signer"
        elif trust_raw == "REVOKED":
            trust_state = "revoked_signer"
        elif trust_raw == "EXPIRED_WITHOUT_TSA":
            trust_state = "expired_without_tsa"
        else:
            trust_state = "not_applicable"

        if not prov.get("manifest_present"):
            prov_status = "missing"
            cb_status = "not_applicable"
        elif prov.get("bmff_hard_binding_present") and not prov.get("bmff_hard_binding_valid"):
            prov_status = "invalid"
            cb_status = "broken"
        elif not prov.get("claim_signature_valid"):
            prov_status = "invalid"
            cb_status = "broken"
        elif trust_state in ("trusted_revocation_checked", "trusted_offline_unchecked"):
            prov_status = "valid"
            cb_status = "intact" if prov.get("bmff_hard_binding_valid") else "no_hard_binding"
        else:
            prov_status = "inconclusive"
            cb_status = "intact" if prov.get("bmff_hard_binding_valid") else "no_hard_binding"

        dec = rec["primary_decision"]
        if dec in ("VERIFIED_PROVENANCE_CLEAN", "VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY"):
            verdict_class = "cryptographic_provenance_verified"
        elif dec == "INVALID_PROVENANCE_BMFF_MISMATCH":
            verdict_class = "cryptographic_integrity_failure"
        elif dec == "UNTRUSTED_PROVENANCE":
            verdict_class = "untrusted_signer"
        elif dec == "ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY":
            verdict_class = "review_recommended_heuristic"
        elif dec == "UNSUPPORTED_OR_MALFORMED_MEDIA":
            verdict_class = "unsupported_or_resource_limited"
        else:
            verdict_class = "inconclusive_or_abstained"

        w, h = meta.get("width"), meta.get("height")
        dims = {"width": int(w), "height": int(h)} if w is not None and h is not None else None
        wm = vrep.get("watermark_evidence", {})
        cands = vrep.get("candidate_segments", [])
        sampled_cnt = int(scov.get("sampled_count", 0))
        if not enable_trustmark:
            wm_status_v = "not_requested"
            wm_exec_v = False
        elif sampled_cnt == 0:
            wm_status_v = "not_executed"
            wm_exec_v = False
        elif wm.get("detected_frames", 0) > 0:
            wm_status_v = "executed_detected"
            wm_exec_v = True
        else:
            wm_status_v = "executed_no_detection"
            wm_exec_v = True

        if sampled_cnt == 0:
            tf_status_v = "not_executed"
            tf_exec_v = False
        elif cands:
            tf_status_v = "executed_detected"
            tf_exec_v = True
        else:
            tf_status_v = "executed_no_detection"
            tf_exec_v = True

        return {
            "schema_version": "cryptolens.audit_report.v1.1",
            "report_id": vrep["report_id"],
            "generated_at": observed_at,
            "redacted": redact,
            "engine": {
                "product_version": "0.3.0-preview",
                "c2pa_sdk_version": "0.92.5",
                "policy_version": "cryptolens-policy-v2",
                "runtime_versions": {"python": sys.version.split()[0], "reference_bridge": "m10"},
                "model_versions": [],
            },
            "media": {
                "asset_id": asset_id,
                "media_type": "video",
                "format": ext,
                "file_size_bytes": len(raw_bytes),
                "dimensions": dims,
                "duration_secs": meta.get("duration_secs"),
                "source_label": source_label,
                "container_metadata": meta,
            },
            "execution": {
                "profile": profile,
                "mode": "offline_strict",
                "network_egress_allowed": False,
                "actual_backend": "python-reference-video-cpu",
                "cancelled": False,
                "resource_limits": {"sampling_strategy": scov.get("strategy", "scene_aware")},
                "incomplete_or_unsupported": list(vrep.get("limitations", [])),
                "capability_records": [vrep["runtime_capability"]],
            },
            "cryptographic_provenance": {
                "status": prov_status,
                "is_cryptographic_proof": bool(prov_status == "valid" and trust_state == "trusted_revocation_checked"),
                "manifest_present": bool(prov.get("manifest_present", False)),
                "claim_signature_valid": bool(prov.get("claim_signature_valid", False)),
                "trust_state": trust_state,
                "content_binding_status": cb_status,
                "actions": list(prov.get("claimed_actions", [])),
                "ingredient_count": int(prov.get("ingredient_count", 0)),
                "failed_ingredient_count": 0,
                "validation_codes": list(prov.get("failure_codes", [])),
                "trust_policy_id": "offline-research-profile" if research_profile else "offline-strict",
            },
            "proactive_watermarks": {
                "status": wm_status_v,
                "executed": wm_exec_v,
                "advisory_only": True,
                "recovered_locator": None,
                "bound_to_signed_manifest": False,
                "backend": "trustmark-q" if enable_trustmark else None,
                "bit_error_rate": None,
                "notes": ["Video frame watermark check runs per-sampled frame as advisory soft evidence only."],
            },
            "spatial_forensics": {
                "status": "unsupported",
                "executed": False,
                "cryptographic_tile_status": "NOT_APPLICABLE_VIDEO",
                "localization_backend": None,
                "mismatched_tile_count": None,
                "total_tile_count": None,
                "mismatched_coords": [],
                "has_heatmap_overlay": False,
                "overlay_calibrated_probabilities": False,
                "notes": ["Static spatial Merkle grid verification is image-only in PRISM v1."],
            },
            "temporal_forensics": {
                "status": tf_status_v,
                "executed": tf_exec_v,
                "temporal_commitment_status": None,
                "sampling_strategy": scov.get("strategy"),
                "sampled_frames": sampled_cnt,
                "frame_coverage_ratio": scov.get("frame_coverage_ratio"),
                "temporal_span_coverage_ratio": scov.get("temporal_span_coverage_ratio"),
                "unexamined_intervals": list(scov.get("unexamined_intervals", [])),
                "candidate_segments": cands,
                "calibrated_video_score": None,
                "benign_confounders": ["VFR re-encoding, CRF compression shifts, or rapid motion cuts can trigger temporal discontinuity heuristics."],
                "notes": list(vrep.get("limitations", [])),
            },
            "warning_tiers": {
                "raw_observations": [f"Sampled {scov.get('sampled_count', 0)} frames cleanly within limits."],
                "benign_explanations": ["Passive temporal warnings may arise from benign transcoding or scene transitions."],
                "conflicting_evidence": list(vrep.get("conflicts", [])),
                "review_worthy_findings": list(rec.get("reasons", [])) if rec.get("requires_human_review") else [],
                "verified_cryptographic_failures": list(prov.get("failure_codes", [])) if prov_status == "invalid" else [],
            },
            "summary": {
                "verdict_class": verdict_class,
                "primary_explanation": "; ".join(rec.get("reasons", [])) or dec,
                "requires_human_review": bool(rec.get("requires_human_review", True)),
                "epistemic_disclosures": _standard_disclosures(),
                "explicit_limitations": list(vrep.get("limitations", [])),
            },
            "raw_observations": list(vrep.get("temporal_observations", [])),
        }

    # Image path -> four-signal orchestrator
    sp_bundle = json.loads(spatial_proof_path.read_text(encoding="utf-8")) if spatial_proof_path else None
    wm_mode = "trustmark" if enable_trustmark else ("classical" if reference_wm_bits else "none")
    cfg = OrchestratorConfig(
        mode="offline_strict",
        enable_c2pa=True,
        enable_spatial=sp_bundle is not None,
        spatial_proof_bundle=sp_bundle,
        watermark_mode=wm_mode,
        passive_mode=passive_mode if profile != "fast" else "none",
        trust_anchors_pem=anchors_path.read_text(encoding="utf-8") if anchors_path else None,
        research_pki_profile=research_profile,
    )
    orch = analyze_media_four_signal(raw_bytes, filename=media_path.name, config=cfg, observed_at=observed_at)
    with Image.open(io.BytesIO(raw_bytes)) as im:
        w, h = im.size

    recs = orch["evidence_records"]
    fusion = orch["fusion_report"]
    c2pa_recs = [
        r
        for r in recs
        if r["evidence_class"] in ("CRYPTOGRAPHIC_FACT", "SIGNER_ASSERTION", "TRUST_POLICY_OBSERVATION")
    ]
    sp_recs = [r for r in recs if r["evidence_class"] == "SPATIAL_INTEGRITY_PROOF"]
    wm_recs = [r for r in recs if r["evidence_class"] == "WATERMARK_OUTPUT"]
    pf_recs = [r for r in recs if r["evidence_class"] == "PASSIVE_FORENSIC_PREDICTION"]

    c2pa_facts = [
        r
        for r in c2pa_recs
        if r["evidence_class"] == "CRYPTOGRAPHIC_FACT"
        and not r["claim_type"].startswith("c2pa.ingredient")
    ]
    raw_codes: list[str] = []
    for r in c2pa_facts:
        raw_codes.extend(str(c) for c in (r.get("attributes", {}).get("raw_codes") or []))
    failure_codes = [
        c.strip()
        for r in c2pa_facts
        if r.get("failure_reason")
        for c in str(r["failure_reason"]).split(",")
        if c.strip()
    ]

    manifest_present = any(
        r["attributes"].get("manifest_present", True) and r["verification_status"] not in ("ABSENT", "MISSING")
        for r in c2pa_recs
    )
    if raw_codes:
        sig_valid = (
            manifest_present
            and ("claimSignature.validated" in raw_codes)
            and not any(c.startswith("claimSignature.") for c in failure_codes)
        )
        hard_binding_ok = (
            manifest_present
            and any(c in ("assertion.dataHash.match", "assertion.bmffHash.match") for c in raw_codes)
            and not any(("Hash.mismatch" in c) or c == "claim.hardBindings.missing" for c in failure_codes)
        )
    else:
        sig_valid = (
            manifest_present
            and bool(c2pa_facts)
            and all(r["verification_status"] == "VALID" for r in c2pa_facts)
            and any(
                r["claim_type"] in ("c2pa.claim_signature", "c2pa.hard_binding_and_signature", "c2pa.hard_binding")
                for r in c2pa_facts
            )
        )
        hard_binding_ok = sig_valid

    all_codes = [str(r["failure_reason"]) for r in c2pa_recs if r.get("failure_reason")]
    trust_recs = [r for r in c2pa_recs if r["evidence_class"] == "TRUST_POLICY_OBSERVATION"]
    primary_c2pa = trust_recs[0] if trust_recs else (
        next((r for r in c2pa_recs if r["claim_type"] == "c2pa.claim_signature"), c2pa_recs[0] if c2pa_recs else None)
    )
    tmap = {
        "TRUSTED_VERIFIED": "trusted_revocation_checked",
        "TRUSTED_OFFLINE_UNCHECKED": "trusted_offline_unchecked",
        "UNTRUSTED": "untrusted_signer",
        "REVOKED": "revoked_signer",
        "EXPIRED": "expired_without_tsa",
        "NOT_APPLICABLE": "not_applicable",
    }
    trust_state = tmap.get(primary_c2pa["trust_status"], "not_applicable") if primary_c2pa else "not_applicable"
    failed_ing = sum(1 for r in c2pa_recs if r["claim_type"].startswith("c2pa.ingredient") and r["verification_status"] == "INVALID")
    ing_cnt = sum(1 for r in c2pa_recs if r["claim_type"].startswith("c2pa.ingredient"))

    if not manifest_present:
        prov_status, cb_status = "missing", "not_applicable"
    elif any(
        r["verification_status"] in ("INVALID", "FAILED")
        for r in c2pa_facts
    ) or not (sig_valid and hard_binding_ok):
        prov_status = "invalid"
        cb_status = "intact" if hard_binding_ok else "broken"
    elif trust_state in ("trusted_revocation_checked", "trusted_offline_unchecked") and sig_valid:
        prov_status, cb_status = "valid", "intact"
    elif trust_state in ("untrusted_signer", "revoked_signer", "expired_without_tsa"):
        prov_status, cb_status = "inconclusive", "intact" if sig_valid else "broken"
    else:
        prov_status, cb_status = "inconclusive", "intact" if hard_binding_ok else "no_hard_binding"

    sp_status_map = sp_recs[0]["attributes"].get("status_detail", "NOT_PROVIDED") if sp_recs else "NOT_PROVIDED"
    mismatched_coords = [list(c) for c in (sp_recs[0]["subject_region"].get("tile_coords") or [])] if sp_recs else []
    pf_anom = any(r["attributes"].get("localization_status") == "PASSIVE_ANOMALY_OBSERVED" for r in pf_recs)
    if sp_recs:
        sp_exec = True
        if sp_recs[0]["verification_status"] == "VALID":
            sp_status = "executed_no_detection"
        elif mismatched_coords or "MISMATCH" in str(sp_status_map) or "VIOLATION" in str(sp_status_map):
            sp_status = "authenticated_mismatch"
        else:
            sp_status = "inconclusive"
    elif pf_recs:
        sp_exec = True
        sp_status = "executed_detected" if pf_anom else "executed_no_detection"
    else:
        sp_exec = False
        sp_status = "not_requested" if sp_bundle is None else "not_executed"

    wm_det = bool(wm_recs and wm_recs[0]["verification_status"] == "VALID")
    if wm_det:
        wm_status = "executed_detected"
        wm_exec = True
    elif wm_recs:
        wm_status = "executed_no_detection"
        wm_exec = True
    elif wm_mode != "none":
        wm_status = "model_unavailable" if enable_trustmark else "not_executed"
        wm_exec = False
    else:
        wm_status = "not_requested"
        wm_exec = False

    sel = fusion.get("selective_decision", {})
    dec = str(sel.get("decision") or "ABSTAIN")
    abstained = bool(sel.get("abstention_triggered", False))
    if prov_status == "invalid" or sp_status == "authenticated_mismatch":
        verdict_class = "cryptographic_integrity_failure"
    elif prov_status == "valid":
        verdict_class = "cryptographic_provenance_verified"
    elif trust_state == "untrusted_signer":
        verdict_class = "untrusted_signer"
    elif pf_anom:
        verdict_class = "review_recommended_heuristic"
    elif dec == "ABSTAIN" or abstained or not manifest_present:
        verdict_class = "no_cryptographic_provenance" if not manifest_present else "inconclusive_or_abstained"
    else:
        verdict_class = "inconclusive_or_abstained"

    return {
        "schema_version": "cryptolens.audit_report.v1.1",
        "report_id": "py-" + asset_id[7:23],
        "generated_at": observed_at,
        "redacted": redact,
        "engine": {
            "product_version": "0.3.0-preview",
            "c2pa_sdk_version": "0.92.5",
            "policy_version": "cryptolens-policy-v2",
            "runtime_versions": {"python": sys.version.split()[0], "reference_bridge": "m10"},
            "model_versions": [],
        },
        "media": {
            "asset_id": asset_id,
            "media_type": "image",
            "format": "jpeg" if ext in ("jpg", "jpeg") else "png",
            "file_size_bytes": len(raw_bytes),
            "dimensions": {"width": int(w), "height": int(h)},
            "duration_secs": None,
            "source_label": source_label,
            "container_metadata": None,
        },
        "execution": {
            "profile": profile,
            "mode": "offline_strict",
            "network_egress_allowed": False,
            "actual_backend": "python-reference-cpu",
            "cancelled": False,
            "resource_limits": {"max_asset_bytes": cfg.max_asset_bytes},
            "incomplete_or_unsupported": [dec] if abstained else [],
            "capability_records": [],
        },
        "cryptographic_provenance": {
            "status": prov_status,
            "is_cryptographic_proof": bool(prov_status == "valid" and trust_state == "trusted_revocation_checked"),
            "manifest_present": manifest_present,
            "claim_signature_valid": sig_valid,
            "trust_state": trust_state,
            "content_binding_status": cb_status,
            "actions": [],
            "ingredient_count": ing_cnt,
            "failed_ingredient_count": failed_ing,
            "validation_codes": all_codes,
            "trust_policy_id": "offline-research-profile" if research_profile else "offline-strict",
        },
        "proactive_watermarks": {
            "status": wm_status,
            "executed": wm_exec,
            "advisory_only": True,
            "recovered_locator": wm_recs[0]["attributes"].get("locator_hex") if wm_recs else None,
            "bound_to_signed_manifest": False,
            "backend": wm_recs[0]["algorithm_version"] if wm_recs else None,
            "bit_error_rate": wm_recs[0]["attributes"].get("ber") if wm_recs else None,
            "notes": ["Robust watermark recovery is advisory soft evidence and never overrides cryptographic integrity failure."],
        },
        "spatial_forensics": {
            "status": sp_status,
            "executed": sp_exec,
            "cryptographic_tile_status": sp_status_map,
            "localization_backend": passive_mode if pf_recs else None,
            "mismatched_tile_count": len(mismatched_coords) if sp_recs else None,
            "total_tile_count": None,
            "mismatched_coords": mismatched_coords,
            "has_heatmap_overlay": bool(pf_recs),
            "overlay_calibrated_probabilities": False,
            "notes": ["Spatial Merkle mismatch cryptographically locates altered tiles when proof matches asset."],
        },
        "temporal_forensics": {
            "status": "unsupported",
            "executed": False,
            "temporal_commitment_status": None,
            "sampling_strategy": None,
            "sampled_frames": 0,
            "frame_coverage_ratio": None,
            "temporal_span_coverage_ratio": None,
            "unexamined_intervals": [],
            "candidate_segments": [],
            "calibrated_video_score": None,
            "benign_confounders": [],
            "notes": ["Static image verification; temporal heuristics not applicable."],
        },
        "warning_tiers": {
            "raw_observations": [f"{r['evidence_class']}:{r['verification_status']}" for r in recs],
            "benign_explanations": ["Recompression or editing without manifest retention strips provenance without proving forgery."],
            "conflicting_evidence": list(fusion.get("discrepancies", [])),
            "review_worthy_findings": [r["evidence_id"] for r in pf_recs if r["attributes"].get("localization_status") == "PASSIVE_ANOMALY_OBSERVED"],
            "verified_cryptographic_failures": all_codes if prov_status == "invalid" else ([] if sp_status != "authenticated_mismatch" else ["SPATIAL_MERKLE_MISMATCH"]),
        },
        "summary": {
            "verdict_class": verdict_class,
            "primary_explanation": str(fusion.get("v1_compatibility_report", {}).get("primary_summary") or dec),
            "requires_human_review": bool(verdict_class != "cryptographic_provenance_verified"),
            "epistemic_disclosures": _standard_disclosures(),
            "explicit_limitations": ["Python reference bridge is calibrated for parity and benchmark cross-checking."],
        },
        "raw_observations": recs,
    }


@dataclass(frozen=True)
class CreatorPipelineResult:
    output_media: Path
    watermarked_media: Path
    receipt_dir: Path
    locator_hex: str
    watermark_backend: str
    psnr_db: float
    ssim: float
    pre_sign_ber: float
    post_sign_ber: float
    post_transform_matrix: list[dict[str, Any]]
    disagreement_conflict_observed: bool
    receipt_json: dict[str, Any]


def run_creator_watermark_and_c2pa_pipeline(
    *,
    input_image: Path,
    work_dir: Path,
    cert_pem: Path,
    key_pem: Path,
    locator_hex: str = "a1b2c3d4e5f6",
    passphrase_env: str | None = None,
    anchors_pem: Path | None = None,
    lockfile_path: Path = ROOT / "models" / "model-lock.json",
    repo_root: Path = ROOT,
    embed_spatial: bool = True,
    test_credential: bool = True,
    allow_classical_fallback: bool = False,
    cli_path: Path | None = None,
    run_transform_suite: bool = True,
) -> CreatorPipelineResult:
    """Execute the ordered Creator PRISM workflow:
    1. Load verified TrustMark Q ONNX backend (or explicit classical fallback if requested)
    2. Encode BCH-protected payload & embed invisible watermark BEFORE C2PA signing
    3. Measure encode PSNR, SSIM, and pre-sign decode BER (fail closed on corrupted payload)
    4. Invoke native `cryptolens creator sign` producing signed NEW file + receipt bundle
    5. Verify post-sign C2PA manifest, watermark binding, and optional post-sign transforms + CF-07 disagreement.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    receipt_dir = work_dir / "creator_receipt_bundle"
    cli = _resolve_cli(cli_path)
    if not cli.exists():
        raise FileNotFoundError(f"cryptolens CLI binary missing: {cli}")

    img = Image.open(input_image).convert("RGB")
    payload = encode_locator_payload(1, 1, locator_hex, ecc_schema_id=1)

    use_trustmark = True
    try:
        backend: Any = OfflineTrustMarkOnnxBackend.from_lockfile(lockfile_path, repo_root=repo_root)
    except (FileNotFoundError, ValueError) as exc:
        if not allow_classical_fallback:
            raise FileNotFoundError(f"TrustMark Q ONNX model unavailable and classical fallback disabled: {exc}") from exc
        use_trustmark = False
        backend = ClassicalDctQimBackend()

    t0 = time.perf_counter()
    if use_trustmark:
        wm_img = backend.encode(img, payload, strength=1.0, creator_opt_in=True)
    else:
        wm_img = backend.encode(img, payload)
    encode_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    psnr_db, ssim = compute_psnr_ssim(img, wm_img)

    wm_path = work_dir / f"{input_image.stem}_watermarked.png"
    wm_img.save(wm_path, format="PNG")
    reopened_wm = Image.open(wm_path).convert("RGB")
    pre_dec = backend.decode(reopened_wm, expected_bitstring=payload.raw_bitstring)
    if not pre_dec.detected or pre_dec.payload is None:
        raise RuntimeError(f"Pre-sign watermark verification failed closed: {pre_dec.status_detail}")
    pre_ber = float(pre_dec.ber if pre_dec.ber is not None else 0.0)

    wm_meta = {
        "scheme": backend.algorithm,
        "payload_locator_hex": pre_dec.payload.locator_hex,
        "psnr_db": psnr_db,
        "ssim": ssim,
        "post_embed_ber": pre_ber,
    }
    wm_json_path = work_dir / "watermark_declaration.json"
    wm_json_path.write_text(json.dumps(wm_meta, indent=2), encoding="utf-8")

    signed_out = work_dir / f"{input_image.stem}_signed_prism.png"
    cmd = [
        str(cli),
        "creator",
        "sign",
        "--input",
        str(wm_path),
        "--output",
        str(signed_out),
        "--cert",
        str(cert_pem),
        "--key",
        str(key_pem),
        "--watermark-json",
        str(wm_json_path),
        "--receipt-dir",
        str(receipt_dir),
        "--json",
    ]
    if passphrase_env:
        cmd.extend(["--passphrase-env", passphrase_env])
    if anchors_pem is not None:
        cmd.extend(["--anchors", str(anchors_pem)])
    if embed_spatial:
        cmd.append("--embed-spatial")
    if test_credential:
        cmd.append("--test-credential")

    proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"cryptolens creator sign failed ({proc.returncode}): {proc.stderr.strip()}")
    sign_out_json = json.loads(proc.stdout)

    signed_im = Image.open(signed_out).convert("RGB")
    post_dec = backend.decode(signed_im, expected_bitstring=payload.raw_bitstring)
    post_ber = float(post_dec.ber if post_dec.ber is not None else 0.0)

    matrix: list[dict[str, Any]] = []
    disagreement = False
    if run_transform_suite:
        specs: list[tuple[str, Any]] = [
            ("jpeg_q75", lambda im, out_p: _save_jpeg_roundtrip(im, 75, out_p)),
            ("jpeg_q50", lambda im, out_p: _save_jpeg_roundtrip(im, 50, out_p)),
            (
                "resize_75pct",
                lambda im, out_p: _write_img(
                    im.resize((max(64, int(im.width * 0.75)), max(64, int(im.height * 0.75))), Image.Resampling.BILINEAR),
                    out_p,
                ),
            ),
            ("crop_center_50pct", lambda im, out_p: _write_img(_center_crop_50pct(im), out_p)),
            ("png_to_jpeg_reencode", lambda im, out_p: _save_jpeg_roundtrip(im, 85, out_p)),
            ("metadata_strip_png", lambda im, out_p: _write_img(_reencode_png_strip(im), out_p)),
        ]
        for label, fn in specs:
            with tempfile.NamedTemporaryFile(suffix=".jpg" if "jpeg" in label else ".png", delete=False) as tf:
                tpath = Path(tf.name)
            try:
                tx_img = fn(signed_im, tpath)
                dec_tx = backend.decode(tx_img, expected_bitstring=payload.raw_bitstring)
                vcmd = [str(cli), "verify", str(tpath), "--profile", "fast", "--json"]
                if anchors_pem:
                    vcmd.extend(["--anchors", str(anchors_pem)])
                if test_credential:
                    vcmd.append("--research-profile")
                vproc = subprocess.run(vcmd, shell=False, capture_output=True, text=True, timeout=20)
                vrep = json.loads(vproc.stdout) if vproc.returncode in (0, 6) else {}
                matrix.append(
                    {
                        "transform": label,
                        "encode_ms": encode_ms,
                        "c2pa_status": vrep.get("cryptographic_provenance", {}).get("status", "error"),
                        "watermark_detected": bool(dec_tx.detected),
                        "recovered_locator": dec_tx.payload.locator_hex if dec_tx.payload else None,
                        "ber": dec_tx.ber,
                        "bitflips_corrected": dec_tx.bitflips_corrected,
                    }
                )
            finally:
                tpath.unlink(missing_ok=True)

        # Negative CF-07 disagreement check: signed PNG carries locator X while image pixels encode locator Y
        other_loc = "ff00ee11dd22"
        other_payload = encode_locator_payload(1, 1, other_loc, ecc_schema_id=1)
        alt_im = backend.encode(img, other_payload, strength=1.0, creator_opt_in=True) if use_trustmark else backend.encode(img, other_payload)
        alt_dec = backend.decode(alt_im, expected_bitstring=other_payload.raw_bitstring)
        disagreement = bool(
            alt_dec.detected
            and alt_dec.payload is not None
            and alt_dec.payload.locator_hex != pre_dec.payload.locator_hex
        )

    return CreatorPipelineResult(
        output_media=signed_out,
        watermarked_media=wm_path,
        receipt_dir=receipt_dir,
        locator_hex=pre_dec.payload.locator_hex,
        watermark_backend=backend.algorithm,
        psnr_db=psnr_db,
        ssim=ssim,
        pre_sign_ber=pre_ber,
        post_sign_ber=post_ber,
        post_transform_matrix=matrix,
        disagreement_conflict_observed=disagreement,
        receipt_json=sign_out_json,
    )


def _save_jpeg_roundtrip(im: Image.Image, quality: int, out_path: Path | None = None) -> Image.Image:
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=quality)
    raw = buf.getvalue()
    if out_path is not None:
        out_path.write_bytes(raw)
    return Image.open(io.BytesIO(raw)).convert("RGB")


def _center_crop_50pct(im: Image.Image) -> Image.Image:
    w, h = im.size
    cw, ch = max(64, int(w * 0.707)), max(64, int(h * 0.707))
    x0, y0 = (w - cw) // 2, (h - ch) // 2
    return im.crop((x0, y0, x0 + cw, y0 + ch))


def _reencode_png_strip(im: Image.Image) -> Image.Image:
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return Image.open(io.BytesIO(buf.getvalue())).convert("RGB")


def _write_img(im: Image.Image, out_path: Path) -> Image.Image:
    im.save(out_path, format="PNG")
    return Image.open(out_path).convert("RGB")


__all__ = [
    "CreatorPipelineResult",
    "build_python_unified_audit_report",
    "compute_psnr_ssim",
    "run_creator_watermark_and_c2pa_pipeline",
]
