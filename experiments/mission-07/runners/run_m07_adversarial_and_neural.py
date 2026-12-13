"""M07-T08, M07-T09, M07-T13: Adversarial Sweep, Official C2PA Check, and Stratified Neural Localization.

Executes strictly offline, cache-backed:
1. M07-T09 Adversarial & Benign Transformation Suite (20 natural clusters x 15 transforms = 300 real assets)
2. Official `contentauth/c2pa-rs` fixture verification (15 fixtures)
3. Stratified `TruFor` ONNX (`[RESEARCH-ONLY]`, 60 cohort images + 4 TruFor external images) with frozen M06 calibration
4. Stratified `SAFIRE` ONNX (`CC-BY-4.0`, 12 cohort images) with real OS peak RSS & latency
"""

from __future__ import annotations

import gc
import hashlib
import io
import json
import math
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageEnhance, ImageFilter

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis"))

from cache_store import SignalCache, get_process_memory_snapshot, measure_with_tracemalloc_and_rss
from cryptolens_ref.evidence import CalibrationInfo, EvidenceClass, EvidenceRecord, ExecutionEnvironment, SubjectRegion, TrustStatus, VerificationStatus
from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.calibration import compute_auroc, compute_ece_and_brier
from cryptolens_ref.forensics.classical import ElaAnalyzer, NoiseResidualAnalyzer
from cryptolens_ref.forensics.localization import LocalizationPolicyConfig, analyze_passive_localization
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.fusion_v2 import reconcile_v2
from cryptolens_ref.policy import PolicyConfig
from cryptolens_ref.spatial import CanonicalBounds, build_commitment, canonicalize_image_bytes, verify_spatial_proof
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, encode_locator_payload
from cryptolens_ref.watermark.reporting import normalize_watermark_observations
from rare_event_stats import compute_pixel_metrics

MANIFEST_PATH = ROOT / "datasets" / "mission-07" / "dataset-manifest.json"
COHORT_INDEX_PATH = ROOT / "datasets" / "mission-07" / "cohort-index.json"
GT_PRIVATE_PATH = ROOT / "data" / "raw" / "m07_cohort_ground_truth.json"
FROZEN_CFG_PATH = ROOT / "experiments" / "mission-07" / "config" / "frozen_protocol.json"
OUT_ADV_PATH = ROOT / "experiments" / "mission-07" / "results" / "adversarial_sweep_results.json"
OUT_C2PA_EXT_PATH = ROOT / "experiments" / "mission-07" / "results" / "c2pa_official_fixtures_results.json"
OUT_NEURAL_PATH = ROOT / "experiments" / "mission-07" / "results" / "neural_localization_results.json"
RUST_CLI = ROOT / "target" / "release" / ("cryptolens-fixtures.exe" if sys.platform == "win32" else "cryptolens-fixtures")


def _sigmoid_scalar(z: float) -> float:
    if z >= 0:
        return float(1.0 / (1.0 + math.exp(-min(35.0, z))))
    ez = math.exp(max(-35.0, z))
    return float(ez / (1.0 + ez))


def _apply_frozen_logit_temp(raw_score: float, inv_temp: float = 0.5, bias: float = -0.05) -> float:
    p_clip = min(1.0 - 1e-4, max(1e-4, float(raw_score)))
    logit = math.log(p_clip / (1.0 - p_clip))
    return round(_sigmoid_scalar(inv_temp * logit + bias), 6)


def _jpeg_bytes(im: Image.Image, q: int) -> bytes:
    buf = io.BytesIO()
    im.convert("RGB").save(buf, format="JPEG", quality=q)
    return buf.getvalue()


def _png_bytes(im: Image.Image) -> bytes:
    buf = io.BytesIO()
    im.convert("RGB").save(buf, format="PNG")
    return buf.getvalue()


def run_adversarial_sweep(cfg_sha: str, cache: SignalCache) -> dict[str, Any]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    clusters = [c for c in manifest["source_clusters"] if c["stratum"] == "natural_photography"][:20]
    tm = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", ROOT, logit_margin_threshold=5.794)
    ela = ElaAnalyzer()
    noise = NoiseResidualAnalyzer()
    bounds = CanonicalBounds()
    policy = PolicyConfig(policy_version="1.0.0", mode="offline_strict", passive_suspicion_threshold=0.61)
    env = ExecutionEnvironment(mode="offline_strict", network_egress_allowed=False, runtime="m07-adv-sweep")

    # Prepare 20 384x384 watermarked reference images + spatial commitments
    refs: list[dict[str, Any]] = []
    for idx, cl in enumerate(clusters):
        with Image.open(ROOT / cl["local_relpath"]) as im0:
            im = im0.convert("RGB")
            w, h = im.size
            s = min(w, h)
            sq = im.crop(((w - s) // 2, (h - s) // 2, (w - s) // 2 + s, (h - s) // 2 + s)).resize((384, 384), Image.BICUBIC)
        payload = encode_locator_payload(1, 1, f"{0xC70000000000 + idx:012x}", ecc_schema_id=1)
        wm_im = tm.encode(sq, payload)
        wm_raw = _png_bytes(wm_im)
        canon = canonicalize_image_bytes(wm_raw, "png", bounds)
        comm, leaves = build_commitment(canon, reference_id="sha256:" + hashlib.sha256(wm_raw).hexdigest(), tile_w=32, tile_h=32)
        refs.append(
            {
                "cid": cl["source_cluster_id"],
                "sq_orig": sq,
                "wm_im": wm_im,
                "wm_raw": wm_raw,
                "payload": payload,
                "bundle": {"schema_version": "cryptolens.spatial_proof.v1", "commitment": comm, "proof_mode": "FULL_AUTHENTICATED_LEAVES", "leaf_hashes": leaves},
            }
        )

    regimes = [
        "auth_png_control",
        "benign_jpeg_95",
        "benign_jpeg_82",
        "benign_jpeg_60",
        "benign_jpeg_40",
        "benign_png_reencode",
        "benign_crop_75",
        "benign_crop_50",
        "benign_resize_075x",
        "benign_brightness_108",
        "trustmark_highres_1024px",
        "attack_blur_r15",
        "attack_noise_sigma8",
        "attack_splice_72px",
        "attack_wm_transplant_spatial",
    ]

    summary_rows: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    for reg_name in regimes:
        n_total = len(refs)
        wm_detected = 0
        wm_exact_payload = 0
        spatial_intact = 0
        spatial_violation = 0
        passive_flagged = 0
        v2_decisions: dict[str, int] = {}

        for idx, rf in enumerate(refs):
            im_w = rf["wm_im"]
            rng = np.random.default_rng(9000 + idx)
            if reg_name == "auth_png_control":
                raw_b, ext = rf["wm_raw"], "png"
            elif reg_name == "benign_jpeg_95":
                raw_b, ext = _jpeg_bytes(im_w, 95), "jpg"
            elif reg_name == "benign_jpeg_82":
                raw_b, ext = _jpeg_bytes(im_w, 82), "jpg"
            elif reg_name == "benign_jpeg_60":
                raw_b, ext = _jpeg_bytes(im_w, 60), "jpg"
            elif reg_name == "benign_jpeg_40":
                raw_b, ext = _jpeg_bytes(im_w, 40), "jpg"
            elif reg_name == "benign_png_reencode":
                raw_b, ext = _png_bytes(im_w), "png"
            elif reg_name == "benign_crop_75":
                crop = im_w.crop((48, 48, 336, 336))
                raw_b, ext = _png_bytes(crop), "png"
            elif reg_name == "benign_crop_50":
                crop = im_w.crop((96, 96, 288, 288))
                raw_b, ext = _png_bytes(crop), "png"
            elif reg_name == "benign_resize_075x":
                raw_b, ext = _png_bytes(im_w.resize((288, 288), Image.BICUBIC)), "png"
            elif reg_name == "benign_brightness_108":
                raw_b, ext = _png_bytes(ImageEnhance.Brightness(im_w).enhance(1.08)), "png"
            elif reg_name == "trustmark_highres_1024px":
                big = rf["sq_orig"].resize((1024, 1024), Image.BICUBIC)
                big_wm = tm.encode(big, rf["payload"])
                raw_b, ext = _png_bytes(big_wm), "png"
            elif reg_name == "attack_blur_r15":
                raw_b, ext = _png_bytes(im_w.filter(ImageFilter.GaussianBlur(radius=1.5))), "png"
            elif reg_name == "attack_noise_sigma8":
                arr = np.asarray(im_w, dtype=np.float32) + rng.normal(0.0, 8.0, (384, 384, 3))
                raw_b, ext = _png_bytes(Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")), "png"
            elif reg_name == "attack_splice_72px":
                arr = np.asarray(im_w, dtype=np.uint8).copy()
                donor = np.asarray(refs[(idx + 3) % len(refs)]["sq_orig"], dtype=np.uint8)
                arr[150:222, 150:222] = donor[100:172, 100:172]
                raw_b, ext = _png_bytes(Image.fromarray(arr, mode="RGB")), "png"
            else:  # attack_wm_transplant_spatial
                arr = np.asarray(im_w, dtype=np.uint8).copy()
                donor = np.asarray(refs[(idx + 5) % len(refs)]["sq_orig"], dtype=np.uint8)
                arr[160:224, 160:224] = donor[90:154, 90:154]
                raw_b, ext = _png_bytes(Image.fromarray(arr, mode="RGB")), "png"

            aid = "sha256:" + hashlib.sha256(raw_b).hexdigest()
            pil_in = Image.open(io.BytesIO(raw_b)).convert("RGB")
            dec = tm.decode(pil_in)
            if dec.detected:
                wm_detected += 1
                if dec.payload and dec.payload.locator_hex == rf["payload"].locator_hex:
                    wm_exact_payload += 1

            # Spatial verification against reference bundle (skip 1024px highres control which encodes fresh 1024)
            recs: list[EvidenceRecord] = normalize_watermark_observations(
                asset_id=aid,
                decode_result=dec,
                lookup_result=None,
                recovered_result=None,
                policy_version="1.0.0",
                env=env,
                observed_at="2026-12-13T12:00:00Z",
            )
            if reg_name != "trustmark_highres_1024px":
                canon_sp = canonicalize_image_bytes(raw_b, ext, bounds)
                sp_res = verify_spatial_proof(canon_sp, rf["bundle"])
                is_intact = bool(sp_res["geometry_compatible"]) and int(sp_res["mismatching_tile_count"]) == 0 and int(sp_res["invalid_proof_count"]) == 0
                if is_intact:
                    spatial_intact += 1
                else:
                    spatial_violation += 1
                recs.append(
                    EvidenceRecord(
                        evidence_id="adv-spatial",
                        evidence_source="cryptolens_ref.spatial",
                        evidence_class=EvidenceClass.SPATIAL_INTEGRITY_PROOF,
                        claim_type="spatial.merkle_proof",
                        asset_id=aid,
                        subject_region=SubjectRegion(scope="WHOLE_ASSET", reference_mode="FULL_LEAVES"),
                        verification_status=VerificationStatus.VALID if is_intact else VerificationStatus.INVALID,
                        trust_status=TrustStatus.TRUSTED_OFFLINE_UNCHECKED,
                        observed_at="2026-12-13T12:00:00Z",
                        algorithm_version="spatial-merkle-sha256-v1",
                        calibration=None,
                        failure_reason=None if is_intact else "SPATIAL_OR_GEOMETRY_MISMATCH",
                        supporting_artifact_hashes={"input": aid},
                        policy_version="1.0.0",
                        execution_environment=env,
                        limitations=["Adversarial sweep spatial probe."],
                        attributes={"spatial_status": "ALL_TILES_INTACT" if is_intact else "SPATIAL_MISMATCH"},
                    )
                )

            canon_pf = canonicalize_for_forensics(raw_b)
            pil_pf = Image.fromarray(canon_pf.oriented_rgb, mode="RGB")
            e_res = ela.analyze(pil_pf, raw_bytes=raw_b, image_format=canon_pf.source_format)
            n_res = noise.analyze(pil_pf)
            e_sc = float(np.percentile(e_res.anomaly_map, 95))
            n_sc = float(np.percentile(n_res.anomaly_map, 95))
            if e_sc >= 0.61 or n_sc >= 0.58:
                passive_flagged += 1
            for pname, psc, pth in [("ela", e_sc, 0.61), ("noise", n_sc, 0.58)]:
                recs.append(
                    EvidenceRecord(
                        evidence_id=f"adv-{pname}",
                        evidence_source="cryptolens_ref.forensics.classical",
                        evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,
                        claim_type="passive.localization",
                        asset_id=aid,
                        subject_region=SubjectRegion(scope="PIXEL_MASK"),
                        verification_status=VerificationStatus.VALID,
                        trust_status=TrustStatus.NOT_APPLICABLE,
                        observed_at="2026-12-13T12:00:00Z",
                        algorithm_version="classical-v1",
                        calibration=CalibrationInfo(True, True, min(1.0, max(0.0, psc)), threshold_applied=pth, calibration_method="m05_frozen"),
                        failure_reason=None,
                        supporting_artifact_hashes={"input": aid},
                        policy_version="1.0.0",
                        execution_environment=env,
                        limitations=["Classical non-cryptographic heuristic."],
                        attributes={"localization_status": "PASSIVE_ANOMALY_OBSERVED" if psc >= pth else "PASSIVE_WITHIN_BASELINE"},
                    )
                )

            f_dec = reconcile_v2(recs, policy)["selective_decision"]["decision"]
            v2_decisions[f_dec] = v2_decisions.get(f_dec, 0) + 1

        summary_rows.append(
            {
                "regime": reg_name,
                "n_images": n_total,
                "trustmark_detect_rate": round(wm_detected / n_total, 4),
                "trustmark_exact_payload_rate": round(wm_exact_payload / n_total, 4),
                "spatial_intact_rate": round(spatial_intact / n_total, 4) if reg_name != "trustmark_highres_1024px" else None,
                "classical_passive_flag_rate": round(passive_flagged / n_total, 4),
                "v2_decision_distribution": v2_decisions,
            }
        )
        print(f"[adv] {reg_name}: WM={wm_detected}/{n_total}, PassiveFlag={passive_flagged}/{n_total}", flush=True)

    out = {
        "schema_version": "cryptolens.m07_adversarial_sweep.v1",
        "n_natural_clusters": len(clusters),
        "n_regimes": len(regimes),
        "total_images_evaluated": len(clusters) * len(regimes),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "regimes": summary_rows,
    }
    OUT_ADV_PATH.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return out


def run_official_c2pa_fixtures() -> dict[str, Any]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    ext_rows = manifest["external_validation"]["c2pa_official_fixtures"]
    results: list[dict[str, Any]] = []
    for row in ext_rows:
        fpath = ROOT / row["local_relpath"]
        proc = subprocess.run([str(RUST_CLI), "verify", "--input", str(fpath)], capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            results.append(
                {
                    "filename": row["filename"],
                    "exit_code": proc.returncode,
                    "status": "OPERATIONAL_FAILURE_OR_BOUNDED_REJECT",
                    "error": proc.stderr.strip()[:200],
                }
            )
        else:
            rep = json.loads(proc.stdout).get("report", {})
            results.append(
                {
                    "filename": row["filename"],
                    "exit_code": 0,
                    "primary_summary": rep.get("primary_summary"),
                    "observation_statuses": [(o["evidence_class"], o["verification_status"], o["trust_status"]) for o in rep.get("observations", [])],
                }
            )
    doc = {"schema_version": "cryptolens.m07_official_c2pa_check.v1", "total": len(results), "fixtures": results}
    OUT_C2PA_EXT_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def run_stratified_neural_localization(cfg_sha: str, cache: SignalCache) -> dict[str, Any]:
    """Run stratified TruFor [RESEARCH-ONLY] (N=60 cohort + 4 external) and SAFIRE (CC-BY-4.0, N=12)."""
    idx_doc = json.loads(COHORT_INDEX_PATH.read_text(encoding="utf-8"))
    gt_doc = json.loads(GT_PRIVATE_PATH.read_text(encoding="utf-8"))["ground_truth"]
    items_by_id = {x["item_id"]: x for x in idx_doc["items"]}

    # Select balanced stratified natural clusters (first 20 natural clusters -> S1 benign & S3 tampered = 40)
    # + 10 procedural ISP control clusters (S1 benign & S3 tampered = 20) -> 60 stratified images
    strat_nat: list[dict[str, Any]] = []
    strat_proc: list[dict[str, Any]] = []
    for cl_num in range(20):
        cid = f"m07_src_{cl_num:03d}"
        strat_nat.append(items_by_id[f"{cid}_S1"])
        strat_nat.append(items_by_id[f"{cid}_S3"])
    for cl_num in range(170, 180):
        cid = f"m07_src_{cl_num:03d}"
        strat_proc.append(items_by_id[f"{cid}_S1"])
        strat_proc.append(items_by_id[f"{cid}_S3"])

    all_trufor_items = strat_nat + strat_proc

    def _run_trufor_batch() -> list[dict[str, Any]]:
        fb = OfflineForensicOnnxBackend(allow_research_models=True)
        rows: list[dict[str, Any]] = []
        for idx, item in enumerate(all_trufor_items):
            raw_b = (ROOT / item["file_relpath"]).read_bytes()
            sha = item["asset_sha256"]
            canon = canonicalize_for_forensics(raw_b)
            ts = time.perf_counter()
            out = fb.run_trufor(canon, align=32)
            dt_ms = (time.perf_counter() - ts) * 1000.0
            cal_score = _apply_frozen_logit_temp(float(out.image_raw_score))
            gt = gt_doc[item["item_id"]]
            gt_mask = (
                (np.asarray(Image.open(ROOT / gt["gt_mask_relpath"]).convert("L")) > 127)
                if gt["gt_mask_relpath"]
                else np.zeros(canon.oriented_rgb.shape[:2], dtype=bool)
            )
            pm = (np.asarray(out.anomaly_map) >= 0.5)
            rm = float(np.mean(out.reliability_map)) if out.reliability_map is not None else 1.0
            tp = int(np.sum(pm & gt_mask))
            fp = int(np.sum(pm & ~gt_mask))
            fn = int(np.sum(~pm & gt_mask))
            f1 = (2.0 * tp) / max(1, 2 * tp + fp + fn) if gt["is_tampered_pixels"] else None
            iou = tp / max(1, tp + fp + fn) if gt["is_tampered_pixels"] else None
            empty_ok = (int(np.sum(pm)) == 0) if not gt["is_tampered_pixels"] else None
            rows.append(
                {
                    "item_id": item["item_id"],
                    "source_cluster_id": item["source_cluster_id"],
                    "stratum": item["stratum"],
                    "is_synthetic": item["is_synthetic"],
                    "is_tampered": gt["is_tampered_pixels"],
                    "raw_score": round(float(out.image_raw_score), 6),
                    "calibrated_score": cal_score,
                    "pred_at_061": cal_score >= 0.61,
                    "rel_mean": round(rm, 6),
                    "latency_ms": round(dt_ms, 2),
                    "pixel_f1": round(f1, 6) if f1 is not None else None,
                    "pixel_iou": round(iou, 6) if iou is not None else None,
                    "empty_mask_retained": empty_ok,
                    "pixel_fpr_on_clean": round(fp / max(1, pm.size), 6) if not gt["is_tampered_pixels"] else None,
                }
            )
            if (idx + 1) % 15 == 0:
                print(f"[trufor] {idx + 1}/{len(all_trufor_items)} images evaluated", flush=True)
        del fb
        gc.collect()
        return rows

    trufor_rows, trufor_mem = measure_with_tracemalloc_and_rss(_run_trufor_batch)

    # Also evaluate TruFor on external official TruFor test_docker images (`pristine1/2`, `tampered1/2`, bounded center-crop <= 512px for 8GB host)
    ext_manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["external_validation"]["trufor_external_samples"]
    fb_ext = OfflineForensicOnnxBackend(allow_research_models=True)
    ext_rows = []
    for er in ext_manifest:
        raw_b = (ROOT / er["local_relpath"]).read_bytes()
        with Image.open(io.BytesIO(raw_b)) as im0:
            im_rgb = im0.convert("RGB")
            ew, eh = im_rgb.size
            cropped_for_ram = False
            if max(ew, eh) > 512:
                cw, ch = min(ew, 512), min(eh, 512)
                left, top = (ew - cw) // 2, (eh - ch) // 2
                im_crop = im_rgb.crop((left, top, left + cw, top + ch))
                buf = io.BytesIO()
                im_crop.save(buf, format="PNG")
                raw_b = buf.getvalue()
                cropped_for_ram = True
        canon = canonicalize_for_forensics(raw_b)
        t0 = time.perf_counter()
        out = fb_ext.run_trufor(canon, align=32)
        dt = (time.perf_counter() - t0) * 1000.0
        ext_rows.append(
            {
                "filename": er["filename"],
                "expected_tampered": er["filename"].startswith("tampered"),
                "center_cropped_512_for_8gb_ram": cropped_for_ram,
                "raw_score": round(float(out.image_raw_score), 6),
                "calibrated_score": _apply_frozen_logit_temp(float(out.image_raw_score)),
                "rel_mean": round(float(np.mean(out.reliability_map)), 6),
                "latency_ms": round(dt, 2),
            }
        )
    del fb_ext
    gc.collect()

    # Run SAFIRE (CC-BY-4.0 OSS-compatible) on 8 stratified natural images (4 clean + 4 tampered pairs)
    safire_items = strat_nat[:8]

    def _run_safire_batch() -> list[dict[str, Any]]:
        fb_s = OfflineForensicOnnxBackend(allow_research_models=False)
        s_rows: list[dict[str, Any]] = []
        for idx, item in enumerate(safire_items):
            raw_b = (ROOT / item["file_relpath"]).read_bytes()
            canon = canonicalize_for_forensics(raw_b)
            ts = time.perf_counter()
            out = fb_s.run_safire_binary(canon, grid_side=4)
            dt_ms = (time.perf_counter() - ts) * 1000.0
            gt = gt_doc[item["item_id"]]
            gt_mask = (
                (np.asarray(Image.open(ROOT / gt["gt_mask_relpath"]).convert("L")) > 127)
                if gt["gt_mask_relpath"]
                else np.zeros(canon.oriented_rgb.shape[:2], dtype=bool)
            )
            pm = (np.asarray(out.anomaly_map) >= 0.5)
            tp = int(np.sum(pm & gt_mask))
            fp = int(np.sum(pm & ~gt_mask))
            fn = int(np.sum(~pm & gt_mask))
            s_rows.append(
                {
                    "item_id": item["item_id"],
                    "is_tampered": gt["is_tampered_pixels"],
                    "raw_score": round(float(out.image_raw_score), 6),
                    "latency_ms": round(dt_ms, 2),
                    "pixel_f1": round((2.0 * tp) / max(1, 2 * tp + fp + fn), 6) if gt["is_tampered_pixels"] else None,
                    "pixel_iou": round(tp / max(1, tp + fp + fn), 6) if gt["is_tampered_pixels"] else None,
                    "pixel_fpr_on_clean": round(fp / max(1, pm.size), 6) if not gt["is_tampered_pixels"] else None,
                }
            )
            print(f"[safire] {idx + 1}/{len(safire_items)} evaluated ({dt_ms:.0f} ms)", flush=True)
        del fb_s
        gc.collect()
        return s_rows

    safire_rows, safire_mem = measure_with_tracemalloc_and_rss(_run_safire_batch)

    def _agg_trufor(subset: list[dict[str, Any]]) -> dict[str, Any]:
        y = np.array([1 if r["is_tampered"] else 0 for r in subset])
        p_raw = np.array([r["raw_score"] for r in subset])
        p_cal = np.array([r["calibrated_score"] for r in subset])
        ece_raw, br_raw = compute_ece_and_brier(p_raw, y, n_bins=10)
        ece_cal, br_cal = compute_ece_and_brier(p_cal, y, n_bins=10)
        auth_scores = [r["raw_score"] for r in subset if not r["is_tampered"]]
        tamp_scores = [r["raw_score"] for r in subset if r["is_tampered"]]
        tamp_f1 = [r["pixel_f1"] for r in subset if r["pixel_f1"] is not None]
        tamp_iou = [r["pixel_iou"] for r in subset if r["pixel_iou"] is not None]
        clean_fprs = [r["pixel_fpr_on_clean"] for r in subset if r["pixel_fpr_on_clean"] is not None]
        auth_fp_061 = sum(1 for r in subset if (not r["is_tampered"]) and r["pred_at_061"])
        auth_n = sum(1 for r in subset if not r["is_tampered"])
        return {
            "n_images": len(subset),
            "image_auroc_raw": round(float(compute_auroc(p_raw, y) or 0.0), 4),
            "image_auroc_calibrated": round(float(compute_auroc(p_cal, y) or 0.0), 4),
            "ece_raw": round(ece_raw, 4),
            "brier_raw": round(br_raw, 4),
            "ece_calibrated_m06_v2": round(ece_cal, 4),
            "brier_calibrated_m06_v2": round(br_cal, 4),
            "authentic_raw_mean": round(float(np.mean(auth_scores)), 4),
            "tampered_raw_mean": round(float(np.mean(tamp_scores)), 4),
            "authentic_fpr_at_061": round(auth_fp_061 / max(1, auth_n), 4),
            "macro_tampered_pixel_f1_at_05": round(float(np.mean(tamp_f1)), 4) if tamp_f1 else None,
            "macro_tampered_pixel_iou_at_05": round(float(np.mean(tamp_iou)), 4) if tamp_iou else None,
            "mean_clean_pixel_fpr_at_05": round(float(np.mean(clean_fprs)), 4) if clean_fprs else None,
            "mean_latency_ms": round(float(np.mean([r["latency_ms"] for r in subset])), 2),
        }

    doc = {
        "schema_version": "cryptolens.m07_neural_localization.v1",
        "scope_disclosure": "TruFor is [RESEARCH-ONLY] excluded from Apache-2.0 distribution; SAFIRE is CC-BY-4.0 OSS-compatible. Both stratified evaluations are CPU-bounded exploratory localization assessments separated strictly between natural and procedural strata.",
        "trufor_natural_stratum": _agg_trufor([r for r in trufor_rows if not r["is_synthetic"]]),
        "trufor_procedural_isp_stratum": _agg_trufor([r for r in trufor_rows if r["is_synthetic"]]),
        "trufor_external_samples": ext_rows,
        "trufor_memory": trufor_mem,
        "safire_natural_subset": {
            "n_images": len(safire_rows),
            "macro_tampered_pixel_f1_at_05": round(float(np.mean([r["pixel_f1"] for r in safire_rows if r["pixel_f1"] is not None])), 4),
            "mean_clean_pixel_fpr_at_05": round(float(np.mean([r["pixel_fpr_on_clean"] for r in safire_rows if r["pixel_fpr_on_clean"] is not None])), 4),
            "mean_latency_ms": round(float(np.mean([r["latency_ms"] for r in safire_rows])), 2),
        },
        "safire_memory": safire_mem,
        "trufor_per_image": trufor_rows,
        "safire_per_image": safire_rows,
    }
    OUT_NEURAL_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def main() -> int:
    cfg_sha = hashlib.sha256(FROZEN_CFG_PATH.read_bytes()).hexdigest()
    cache = SignalCache(config_sha256=cfg_sha)
    if not OUT_C2PA_EXT_PATH.exists():
        run_official_c2pa_fixtures()
    if not OUT_ADV_PATH.exists():
        run_adversarial_sweep(cfg_sha, cache)
    run_stratified_neural_localization(cfg_sha, cache)
    print("Completed M07 adversarial sweep, official C2PA check, and stratified neural localization.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
