"""Mission 06 (M06-T07) Forensic & Watermark Calibration Integrity & Stratum Audit.

Fits and selects calibration strictly within the `calibration` split using Leave-One-Source-Cluster-Out
cross-validation (k=6 clusters, n=48), explicitly allows rejecting a method if it worsens CV calibration,
and evaluates watermark logit attenuation across resolution strata (256, 512, 1024).
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend
from cryptolens_ref.forensics.calibration import compute_auroc, compute_ece_and_brier, fit_regularized_platt
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.watermark import OfflineTrustMarkOnnxBackend, generate_random_locator_payload

OUT_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "datasets" / "forensics" / "manifest.json"


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z_c = np.clip(z, -35.0, 35.0)
    return 1.0 / (1.0 + np.exp(-z_c))


def _logit(p: np.ndarray) -> np.ndarray:
    p_c = np.clip(p, 1e-4, 1.0 - 1e-4)
    return np.log(p_c / (1.0 - p_c))


def _fit_logit_temp_and_bias(raw: np.ndarray, y: np.ndarray, l2_t: float = 0.05) -> tuple[float, float]:
    l = _logit(raw)
    best_obj = 1e18
    best_params = (1.0, 0.0)
    for inv_t in np.linspace(0.20, 1.50, 53):
        for b in np.linspace(-1.0, 1.0, 41):
            p = _sigmoid(inv_t * l + b)
            nll = float(-np.mean(y * np.log(np.clip(p, 1e-6, 1 - 1e-6)) + (1 - y) * np.log(np.clip(1 - p, 1e-6, 1 - 1e-6))))
            obj = nll + l2_t * float((inv_t - 1.0) ** 2) + 0.02 * float(b ** 2)
            if obj < best_obj:
                best_obj = obj
                best_params = (float(inv_t), float(b))
    return best_params


def _apply_rel_shrinkage(probs: np.ndarray, rel_mean: np.ndarray, gamma: float = 0.35) -> np.ndarray:
    # Pull low-reliability predictions smoothly toward max-uncertainty 0.5
    w = np.clip(rel_mean ** gamma, 0.25, 1.0)
    return w * probs + (1.0 - w) * 0.5


def run_calibration_audit() -> dict[str, Any]:
    t0 = time.perf_counter()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    backend = OfflineForensicOnnxBackend(allow_research_models=True)

    cal_rows: list[dict[str, Any]] = []
    eval_rows: list[dict[str, Any]] = []
    for r in manifest["records"]:
        if r["ground_truth_category"] == "fully_synthetic":
            continue
        raw_bytes = (ROOT / "datasets" / "forensics" / r["file"]).read_bytes()
        canon = canonicalize_for_forensics(raw_bytes)
        out = backend.run_trufor(canon, align=32)
        y = 0 if r["ground_truth_category"].startswith(("authentic", "benign_edit")) else 1
        rec = {
            "asset_id": r["asset_id"],
            "source_id": r["source_id"],
            "split": r["split"],
            "category": r["ground_truth_category"],
            "is_synthetic_isp": bool(r["source_id"].startswith("fsrc_04") or r["source_id"].startswith("fsrc_05") or r["source_id"].startswith("fsrc_10") or r["source_id"].startswith("fsrc_11")),
            "raw_score": float(out.image_raw_score),
            "rel_mean": float(np.mean(out.reliability_map)) if out.reliability_map is not None else 1.0,
            "y": y,
        }
        if r["split"] == "calibration":
            cal_rows.append(rec)
        elif r["split"] == "pilot_eval":
            eval_rows.append(rec)

    cal_raw = np.array([x["raw_score"] for x in cal_rows])
    cal_y = np.array([x["y"] for x in cal_rows])
    cal_rel = np.array([x["rel_mean"] for x in cal_rows])
    cal_src = np.array([x["source_id"] for x in cal_rows])
    eval_raw = np.array([x["raw_score"] for x in eval_rows])
    eval_y = np.array([x["y"] for x in eval_rows])
    eval_rel = np.array([x["rel_mean"] for x in eval_rows])

    # Strictly within calibration: LOO-Source-Cluster-CV (k=6 folds)
    sources = sorted(set(cal_src))
    loo_preds = {"uncalibrated": [], "platt_linear": [], "logit_temperature": [], "reliability_shrunk_platt": []}
    loo_labels: list[int] = []
    for hold in sources:
        m_tr = cal_src != hold
        m_va = cal_src == hold
        a_p, b_p = fit_regularized_platt(cal_raw[m_tr], cal_y[m_tr], l2_reg=1e-2)
        inv_t, b_t = _fit_logit_temp_and_bias(cal_raw[m_tr], cal_y[m_tr])

        p_platt_va = _sigmoid(a_p * cal_raw[m_va] + b_p)
        p_temp_va = _sigmoid(inv_t * _logit(cal_raw[m_va]) + b_t)
        p_rel_va = _apply_rel_shrinkage(p_platt_va, cal_rel[m_va], gamma=0.5)

        loo_preds["uncalibrated"].extend(cal_raw[m_va].tolist())
        loo_preds["platt_linear"].extend(p_platt_va.tolist())
        loo_preds["logit_temperature"].extend(p_temp_va.tolist())
        loo_preds["reliability_shrunk_platt"].extend(p_rel_va.tolist())
        loo_labels.extend(cal_y[m_va].tolist())

    loo_y_arr = np.array(loo_labels)
    cv_summary: dict[str, Any] = {}
    for name, preds in loo_preds.items():
        p_arr = np.array(preds)
        ece, brier = compute_ece_and_brier(p_arr, loo_y_arr, n_bins=10)
        cv_summary[name] = {
            "loo_cv_ece": round(ece, 4),
            "loo_cv_brier": round(brier, 4),
            "loo_cv_auroc": round(compute_auroc(p_arr, loo_y_arr) or 0.0, 4),
            "beats_uncalibrated_brier": brier < cv_summary["uncalibrated"]["loo_cv_brier"] if name != "uncalibrated" else False,
        }

    # Pick lowest-Brier candidate strictly from calibration LOO-CV (fallback to uncalibrated if worse)
    best_method = min(cv_summary.keys(), key=lambda m: (cv_summary[m]["loo_cv_brier"], cv_summary[m]["loo_cv_ece"]))

    # Fit full calibration params cleanly (zero pilot_eval involvement) & evaluate ONE-SHOT on pilot_eval for audit transparency
    a_full, b_full = fit_regularized_platt(cal_raw, cal_y, l2_reg=1e-2)
    inv_t_full, b_t_full = _fit_logit_temp_and_bias(cal_raw, cal_y)
    eval_probs = {
        "uncalibrated": eval_raw,
        "platt_linear": _sigmoid(a_full * eval_raw + b_full),
        "logit_temperature": _sigmoid(inv_t_full * _logit(eval_raw) + b_t_full),
        "reliability_shrunk_platt": _apply_rel_shrinkage(_sigmoid(a_full * eval_raw + b_full), eval_rel, gamma=0.5),
    }
    eval_summary = {}
    for name, p_arr in eval_probs.items():
        ece, brier = compute_ece_and_brier(p_arr, eval_y, n_bins=10)
        eval_summary[name] = {"eval_ece": round(ece, 4), "eval_brier": round(brier, 4)}

    # Stratum diagnosis: Natural / Public imagery vs Procedural Synthetic ISP
    nat_cal = [x for x in cal_rows if not x["is_synthetic_isp"]]
    isp_cal = [x for x in cal_rows if x["is_synthetic_isp"]]
    nat_eval = [x for x in eval_rows if not x["is_synthetic_isp"]]
    isp_eval = [x for x in eval_rows if x["is_synthetic_isp"]]
    strata_diag = {
        "natural_or_public_cal_auth_mean": round(float(np.mean([x["raw_score"] for x in nat_cal if x["y"] == 0])), 4),
        "natural_or_public_eval_auth_mean": round(float(np.mean([x["raw_score"] for x in nat_eval if x["y"] == 0])), 4),
        "procedural_isp_cal_auth_mean": round(float(np.mean([x["raw_score"] for x in isp_cal if x["y"] == 0])), 4),
        "procedural_isp_eval_auth_mean": round(float(np.mean([x["raw_score"] for x in isp_eval if x["y"] == 0])), 4),
    }

    # Watermark resolution-stratum logit attenuation curve
    del backend
    tm = OfflineTrustMarkOnnxBackend.from_lockfile(ROOT / "models" / "model-lock.json", repo_root=ROOT, logit_margin_threshold=5.794)
    wm_strata = {}
    for res in (256, 384, 512, 1024):
        margins = []
        detected = 0
        for s in (91, 92, 93, 94):
            rng = np.random.default_rng(s)
            yy, xx = np.mgrid[0:res, 0:res]
            arr = np.zeros((res, res, 3), dtype=np.float32)
            arr[:, :, 0] = 115 + 50 * np.sin(xx / 18.0) + rng.normal(0, 8, (res, res))
            arr[:, :, 1] = 120 + 45 * np.cos(yy / 16.0) + rng.normal(0, 8, (res, res))
            arr[:, :, 2] = 110 + 40 * np.sin((xx + yy) / 22.0) + rng.normal(0, 8, (res, res))
            im = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")
            pl = generate_random_locator_payload(1, 1)
            dec = tm.decode(tm.encode(im, pl, creator_opt_in=True), expected_bitstring=pl.raw_bitstring)
            margins.append(float(dec.confidence_margin))
            if dec.detected:
                detected += 1
        wm_strata[f"{res}x{res}"] = {
            "n": 4,
            "detected_at_5.794": detected,
            "mean_margin": round(float(np.mean(margins)), 3),
            "min_margin": round(float(np.min(margins)), 3),
        }

    frozen_obj = {
        "schema_version": "cryptolens.forensic_calibration.v2",
        "selected_method": best_method,
        "selection_criterion": "lowest_calibration_loo_source_cluster_brier_no_eval_leakage",
        "platt_linear": {"coef": round(a_full, 6), "intercept": round(b_full, 6)},
        "logit_temperature": {"inv_temp": round(inv_t_full, 6), "bias": round(b_t_full, 6)},
        "reliability_shrinkage_gamma": 0.5,
        "calibration_loo_cv": cv_summary,
        "one_shot_pilot_eval_comparison": eval_summary,
        "domain_shift_strata": strata_diag,
        "watermark_resolution_attenuation": wm_strata,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
    }
    raw_bytes = json.dumps(frozen_obj, indent=2, sort_keys=True).encode("utf-8")
    frozen_obj["config_sha256"] = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    (OUT_DIR / "frozen_calibration_m06_v2.json").write_text(json.dumps(frozen_obj, indent=2), encoding="utf-8")
    print(json.dumps({"selected_method": best_method, "cv": cv_summary, "eval": eval_summary, "strata": strata_diag, "wm": wm_strata}, indent=2))
    return frozen_obj


if __name__ == "__main__":
    run_calibration_audit()
