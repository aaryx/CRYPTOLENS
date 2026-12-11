"""Execute M05-T10 calibration fit (strictly calibration split) and M05-T11 pilot benchmark."""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.forensics.backend import OfflineForensicOnnxBackend, RawLearnedForensicOutputs
from cryptolens_ref.forensics.calibration import (
    FittedDetectorCalibration,
    cluster_bootstrap_ci,
    compute_auprc,
    compute_auroc,
    compute_ece_and_brier,
    compute_risk_coverage_aurc,
    fit_calibration_on_split,
)
from cryptolens_ref.forensics.classical import (
    CopyMoveOrbAnalyzer,
    ElaAnalyzer,
    JpegBlockAnalyzer,
    LocalFrequencyAnalyzer,
    NoiseResidualAnalyzer,
)
from cryptolens_ref.forensics.localization import LocalizationPolicyConfig, analyze_passive_localization, paint_state_overlay
from cryptolens_ref.forensics.preprocessing import canonicalize_for_forensics
from cryptolens_ref.forensics.reporting import build_localization_report

MANIFEST_PATH = ROOT / "datasets" / "forensics" / "manifest.json"
OUT_DIR = Path(__file__).resolve().parent
FIG_DIR = OUT_DIR / "figures"


def _classical_score(detector_id: str, metrics: dict[str, Any], anom_map: np.ndarray) -> float:
    p99 = float(np.percentile(anom_map, 99))
    p95 = float(np.percentile(anom_map, 95))
    mean = float(np.mean(anom_map))
    if detector_id == "classical_copymove_orb":
        return float(np.clip(metrics.get("image_score", p99), 0.0, 1.0))
    if detector_id in ("classical_noise", "classical_jpeg_block", "classical_frequency"):
        # Robust peak-to-median contrast captures localized spatial discontinuities cleanly
        p50 = float(np.percentile(anom_map, 50))
        return float(np.clip(0.55 * (p99 - p50) + 0.45 * p95, 0.0, 1.0))
    return float(np.clip(0.6 * (p99 - mean) + 0.4 * p95, 0.0, 1.0))


def _load_mask(entry: dict[str, Any], target_hw: tuple[int, int]) -> np.ndarray | None:
    mrel = entry.get("mask_file")
    if not mrel:
        return None
    mpath = ROOT / "datasets" / "forensics" / mrel
    if not mpath.exists():
        return None
    arr = np.asarray(Image.open(mpath).convert("L"), dtype=np.uint8)
    if arr.shape != target_hw:
        arr = np.asarray(
            Image.fromarray(arr, mode="L").resize((target_hw[1], target_hw[0]), resample=Image.Resampling.NEAREST),
            dtype=np.uint8,
        )
    return (arr > 127).astype(np.uint8)


def _compute_pixel_metrics(pred_maps: list[np.ndarray], masks: list[np.ndarray], pixel_threshold: float) -> dict[str, Any]:
    if not pred_maps:
        return {"mean_iou": None, "pooled_pixel_f1": None, "pixel_auprc": None, "count": 0}
    ious: list[float] = []
    tp = fp = fn = 0
    all_scores: list[np.ndarray] = []
    all_labels: list[np.ndarray] = []
    for p, gt in zip(pred_maps, masks):
        pb = p >= pixel_threshold
        gb = gt > 0
        inter = int(np.sum(pb & gb))
        union = int(np.sum(pb | gb))
        ious.append(inter / float(max(1, union)))
        tp += inter
        fp += int(np.sum(pb & (~gb)))
        fn += int(np.sum((~pb) & gb))
        # Deterministic 16x16 stride subsample for tractable pooled pixel AUPRC
        all_scores.append(p[::4, ::4].ravel())
        all_labels.append(gb[::4, ::4].ravel().astype(np.int32))
    pooled_f1 = (2.0 * tp) / float(max(1, 2 * tp + fp + fn))
    px_auprc = compute_auprc(np.concatenate(all_scores), np.concatenate(all_labels))
    return {
        "mean_iou": round(float(np.mean(ious)), 4),
        "pooled_pixel_f1": round(pooled_f1, 4),
        "pixel_auprc": round(px_auprc, 4) if px_auprc is not None else None,
        "count": len(ious),
    }


def _save_benchmark_plots(
    eval_results: dict[str, Any],
    sample_records: list[dict[str, Any]],
    qual_examples: list[dict[str, Any]],
) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    FIG_DIR.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    # 1. Detector AUROC & Balanced Accuracy summary bar chart (pilot_eval)
    dets = list(eval_results.keys())
    aurocs = [eval_results[d]["image_metrics"]["auroc"] or 0.0 for d in dets]
    bals = [eval_results[d]["image_metrics"]["balanced_accuracy"] or 0.0 for d in dets]

    fig, ax = plt.subplots(figsize=(9, 4.5))
    x = np.arange(len(dets))
    w = 0.36
    ax.bar(x - w / 2, aurocs, w, label="Image AUROC", color="#1d4ed8")
    ax.bar(x + w / 2, bals, w, label="Balanced Accuracy (Frozen Threshold)", color="#0f766e")
    ax.set_ylim(0.0, 1.05)
    ax.set_xticks(x)
    ax.set_xticklabels(dets, rotation=22, ha="right", fontsize=8)
    ax.set_ylabel("Score [0, 1]")
    ax.set_title("CRYPTOLENS M05 Pilot Eval (n=48 non-synthetic + SAFIRE n=14 subset, frozen calibration)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(frameon=True)
    fig.tight_layout()
    p1 = FIG_DIR / "detector_image_comparison.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight")
    plt.close(fig)
    generated.append(str(p1.relative_to(ROOT)))

    # 2. Risk-Coverage AURC plot for learned vs top classical detectors
    fig, ax = plt.subplots(figsize=(7.5, 4.5))
    styles = [("#b91c1c", "-o"), ("#1d4ed8", "-s"), ("#047857", "--^"), ("#7c3aed", ":d")]
    idx = 0
    for d in dets:
        curve = eval_results[d]["risk_coverage"]["curve"]
        if not curve:
            continue
        col, fmt = styles[idx % len(styles)]
        idx += 1
        covs = [pt["coverage"] for pt in curve]
        risks = [pt["risk"] for pt in curve]
        aurc_val = eval_results[d]["risk_coverage"]["aurc"]
        ax.plot(covs, risks, fmt, color=col, label=f"{d} (AURC={aurc_val:.3f})", linewidth=1.8)
    ax.set_xlabel("Coverage Fraction (Retained After Abstention)")
    ax.set_ylabel("Selective Error Risk (1 - Accuracy)")
    ax.set_title("Risk-Coverage Curves on Disjoint pilot_eval Split")
    ax.set_xlim(0.45, 1.03)
    ax.set_ylim(-0.02, 0.65)
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend(fontsize=8)
    fig.tight_layout()
    p2 = FIG_DIR / "risk_coverage_curves.png"
    fig.savefig(p2, dpi=150)
    plt.close(fig)
    generated.append(str(p2.relative_to(ROOT)))

    # 3. Qualitative Localization Visual Panels (Original | GT Mask | TruFor Anomaly | TruFor Reliability | State Overlay)
    for ex in qual_examples[:4]:
        fig, axes = plt.subplots(1, 5, figsize=(15, 3.2))
        axes[0].imshow(ex["rgb"])
        axes[0].set_title(f"{ex['category']}\n({ex['asset_id']})", fontsize=8)
        axes[1].imshow(ex["gt_mask"] if ex["gt_mask"] is not None else np.zeros(ex["rgb"].shape[:2]), cmap="gray", vmin=0, vmax=1)
        axes[1].set_title("GT Mask", fontsize=8)
        axes[2].imshow(ex["anom_map"], cmap="inferno", vmin=0, vmax=1)
        axes[2].set_title(f"Anomaly\n(p={ex['cal_score']:.2f})", fontsize=8)
        axes[3].imshow(ex["rel_map"], cmap="viridis", vmin=0, vmax=1)
        axes[3].set_title("Reliability\n(Learned Head)", fontsize=8)
        ov_img = np.asarray(Image.open(ex["overlay_bytes"]))
        axes[4].imshow(ov_img)
        axes[4].set_title(f"State Overlay\n({ex['decision_label']})", fontsize=8)
        for a in axes:
            a.axis("off")
        fig.tight_layout(rect=[0.0, 0.0, 1.0, 0.90])
        qp = FIG_DIR / f"qual_{ex['asset_id']}.png"
        fig.savefig(qp, dpi=140, bbox_inches="tight")
        plt.close(fig)
        generated.append(str(qp.relative_to(ROOT)))

    return generated


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--replot-only", action="store_true")
    args = parser.parse_args()

    t0 = time.perf_counter()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assets = manifest["records"]
    corpus_dir = ROOT / "datasets" / "forensics"

    if args.replot_only:
        existing = json.loads((OUT_DIR / "benchmark_results.json").read_text(encoding="utf-8"))
        eval_summary = existing["detectors"]
        fcal = eval_summary["trufor_research"]["calibration"]
        pol_cfg = LocalizationPolicyConfig(
            image_threshold=fcal["image_threshold"],
            pixel_threshold=fcal["pixel_threshold"],
            calibrated=True,
            calibration_method="platt_l2",
            platt_coef=fcal["platt_coef"],
            platt_intercept=fcal["platt_intercept"],
            ece=fcal["calibration_ece"],
            empirical_fpr=fcal["calibration_empirical_fpr"],
        )
        backend = OfflineForensicOnnxBackend(allow_research_models=True, intra_op_threads=4)
        qual_examples = []
        wanted = {"authentic", "benign_edit_jpeg", "splicing", "copy_move"}
        seen_cats = set()
        for entry in assets:
            if entry["split"] != "pilot_eval" or entry["ground_truth_category"] not in wanted or entry["ground_truth_category"] in seen_cats:
                continue
            seen_cats.add(entry["ground_truth_category"])
            canon = canonicalize_for_forensics((corpus_dir / entry["file"]).read_bytes())
            tr_out = backend.run_trufor(canon, align=32)
            loc = analyze_passive_localization(canon, tr_out, pol_cfg)
            ov_bytes = paint_state_overlay(canon.oriented_rgb, loc.state_map)
            import io
            qual_examples.append({
                "asset_id": entry["asset_id"],
                "category": entry["ground_truth_category"],
                "rgb": canon.oriented_rgb,
                "gt_mask": _load_mask(entry, canon.oriented_shape),
                "anom_map": loc.anomaly_map,
                "rel_map": loc.reliability_map,
                "cal_score": loc.calibrated_score or 0.0,
                "decision_label": loc.decision_label,
                "overlay_bytes": io.BytesIO(ov_bytes),
            })
        figs = _save_benchmark_plots(eval_summary, [], qual_examples)
        existing["figures"] = figs
        (OUT_DIR / "benchmark_results.json").write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        print("Replotted cleanly:", figs)
        return 0
    print(f"Loaded forensics corpus: {len(assets)} assets")

    backend = OfflineForensicOnnxBackend(allow_research_models=True, intra_op_threads=4)
    # Verify artifacts cleanly offline before processing a single asset
    trufor_entry, _ = backend.verify_model_entry("trufor-research-v1")
    safire_enc_entry, _ = backend.verify_model_entry("safire-encoder-v1")
    safire_dec_entry, _ = backend.verify_model_entry("safire-decoder-v1")
    print(f"Verified ONNX locks: TruFor={trufor_entry['sha256'][:12]}, SAFIRE={safire_enc_entry['sha256'][:12]}")

    classical_analyzers = {
        "classical_ela": ElaAnalyzer(resave_quality=90),
        "classical_noise": NoiseResidualAnalyzer(block_size=16),
        "classical_jpeg_block": JpegBlockAnalyzer(cell_size=32),
        "classical_frequency": LocalFrequencyAnalyzer(block_size=32),
        "classical_copymove_orb": CopyMoveOrbAnalyzer(max_keypoints=1500, min_spatial_dist=20.0),
    }

    # Measure SAFIRE single-image latency on CPU to determine safe coverage schedule cleanly within budget
    sample_raw = (corpus_dir / assets[0]["file"]).read_bytes()
    sample_canon = canonicalize_for_forensics(sample_raw)
    t_s0 = time.perf_counter()
    _ = backend.run_safire_binary(sample_canon, grid_side=6)
    safire_single_s = time.perf_counter() - t_s0
    print(f"Measured SAFIRE ONNX CPU single-image latency (grid_side=6): {safire_single_s:.2f}s")

    # Select all calibration + all pilot_eval for classical + TruFor; select deterministic balanced subset for SAFIRE if > 2.5s/img
    safire_ids: set[str] = set()
    if safire_single_s <= 2.5:
        safire_ids = {a["asset_id"] for a in assets}
    else:
        # Balanced stratified subset: 12 calibration (6 neg, 6 pos, 2 syn) + 16 pilot_eval (6 neg, 8 pos, 2 syn)
        for sp_name, max_neg, max_pos, max_syn in (("calibration", 6, 6, 2), ("pilot_eval", 6, 8, 2)):
            c_neg = c_pos = c_syn = 0
            for a in assets:
                if a["split"] != sp_name:
                    continue
                cat = a["ground_truth_category"]
                if cat == "fully_synthetic":
                    if c_syn < max_syn:
                        safire_ids.add(a["asset_id"])
                        c_syn += 1
                elif cat == "authentic" or cat.startswith("benign_edit"):
                    if c_neg < max_neg:
                        safire_ids.add(a["asset_id"])
                        c_neg += 1
                elif c_pos < max_pos:
                    safire_ids.add(a["asset_id"])
                    c_pos += 1
    print(f"SAFIRE evaluation scope: {len(safire_ids)}/{len(assets)} stratified assets")

    detectors = ["trufor_research", "safire_permissive"] + list(classical_analyzers.keys())
    per_asset: dict[str, dict[str, Any]] = {}

    for idx, entry in enumerate(assets):
        aid = entry["asset_id"]
        fpath = corpus_dir / entry["file"]
        raw_bytes = fpath.read_bytes()
        canon = canonicalize_for_forensics(raw_bytes)
        pil_img = Image.fromarray(canon.oriented_rgb, mode="RGB")
        gt_mask = _load_mask(entry, canon.oriented_shape)
        cat = entry["ground_truth_category"]
        is_fully_syn = (cat == "fully_synthetic")
        is_manip = (not is_fully_syn) and (cat != "authentic") and (not cat.startswith("benign_edit"))
        rec: dict[str, Any] = {
            "asset_id": aid,
            "source_id": entry["source_id"],
            "split": entry["split"],
            "category": cat,
            "ground_truth_category": cat,
            "is_fully_synthetic": is_fully_syn,
            "y_img": 1 if is_manip else 0,
            "gt_mask": gt_mask,
            "oriented_rgb": canon.oriented_rgb,
            "canon": canon,
            "detectors": {},
        }

        # TruFor ONNX
        tr_out = backend.run_trufor(canon, align=32)
        rec["detectors"]["trufor_research"] = {
            "raw_score": tr_out.image_raw_score,
            "anomaly_map": tr_out.anomaly_map,
            "reliability_map": tr_out.reliability_map,
            "raw_out": tr_out,
        }

        # SAFIRE ONNX (if included)
        if aid in safire_ids:
            sf_out = backend.run_safire_binary(canon, grid_side=6)
            rec["detectors"]["safire_permissive"] = {
                "raw_score": sf_out.image_raw_score,
                "anomaly_map": sf_out.anomaly_map,
                "reliability_map": None,
                "raw_out": sf_out,
            }

        # Classical baselines
        for cname, canalyzer in classical_analyzers.items():
            if cname in ("classical_ela", "classical_jpeg_block"):
                cres = canalyzer.analyze(pil_img, raw_bytes=raw_bytes, image_format=canon.source_format)
            else:
                cres = canalyzer.analyze(pil_img)
            sc = _classical_score(cname, cres.summary_metrics, cres.anomaly_map) if cres.status == "OK" else 0.0
            rec["detectors"][cname] = {
                "raw_score": sc,
                "anomaly_map": cres.anomaly_map,
                "reliability_map": cres.reliability_map,
                "status": cres.status,
            }

        per_asset[aid] = rec
        if (idx + 1) % 10 == 0:
            print(f"  processed {idx + 1}/{len(assets)} assets ({time.perf_counter() - t0:.1f}s elapsed)", flush=True)

    # Phase 1: Fit calibration strictly on non-synthetic calibration split
    frozen_cal: dict[str, FittedDetectorCalibration] = {}
    for det_id in detectors:
        cal_items = [
            r for r in per_asset.values()
            if r["split"] == "calibration" and not r["is_fully_synthetic"] and det_id in r["detectors"]
        ]
        if not cal_items:
            continue
        raw_scores = np.array([r["detectors"][det_id]["raw_score"] for r in cal_items], dtype=np.float64)
        labels = np.array([r["y_img"] for r in cal_items], dtype=np.int32)
        src_ids = [r["source_id"] for r in cal_items]
        px_pos = [r["detectors"][det_id]["anomaly_map"] for r in cal_items if r["y_img"] == 1 and r["gt_mask"] is not None]
        mk_pos = [r["gt_mask"] for r in cal_items if r["y_img"] == 1 and r["gt_mask"] is not None]
        px_neg = [r["detectors"][det_id]["anomaly_map"] for r in cal_items if r["y_img"] == 0]
        fitted = fit_calibration_on_split(
            detector_id=det_id,
            raw_scores=raw_scores,
            labels=labels,
            source_ids=src_ids,
            pixel_probs_pos=px_pos,
            pixel_masks_pos=mk_pos,
            pixel_probs_neg=px_neg,
            split_names=[r["split"] for r in cal_items],
        )
        frozen_cal[det_id] = fitted

    frozen_path = OUT_DIR / "frozen_calibration_v1.json"
    frozen_payload = {
        "schema_version": "cryptolens.forensic_calibration.v1",
        "fit_split": "calibration",
        "safire_single_image_cpu_sec": round(safire_single_s, 3),
        "detectors": {k: v.to_dict() for k, v in frozen_cal.items()},
    }
    frozen_path.write_text(json.dumps(frozen_payload, indent=2) + "\n", encoding="utf-8")
    print(f"Froze calibration parameters strictly on calibration split -> {frozen_path.relative_to(ROOT)}")

    # Phase 2: One-shot evaluation on disjoint pilot_eval split (+ separate synthetic category)
    eval_summary: dict[str, Any] = {}
    qual_examples: list[dict[str, Any]] = []

    for det_id, fcal in frozen_cal.items():
        eval_items = [
            r for r in per_asset.values()
            if r["split"] == "pilot_eval" and not r["is_fully_synthetic"] and det_id in r["detectors"]
        ]
        raw_sc = np.array([r["detectors"][det_id]["raw_score"] for r in eval_items], dtype=np.float64)
        cal_probs = fcal.apply_platt(raw_sc)
        y = np.array([r["y_img"] for r in eval_items], dtype=np.int32)
        src_ids = [r["source_id"] for r in eval_items]
        preds = (cal_probs >= fcal.image_threshold).astype(np.int32)

        tp = int(np.sum((preds == 1) & (y == 1)))
        tn = int(np.sum((preds == 0) & (y == 0)))
        fp = int(np.sum((preds == 1) & (y == 0)))
        fn = int(np.sum((preds == 0) & (y == 1)))
        tpr = tp / float(max(1, tp + fn))
        fpr = fp / float(max(1, tn + fp))
        bal_acc = 0.5 * (tpr + (1.0 - fpr))
        f1 = (2.0 * tp) / float(max(1, 2 * tp + fp + fn))
        auroc = compute_auroc(cal_probs, y)
        auprc = compute_auprc(cal_probs, y)
        ece, brier = compute_ece_and_brier(cal_probs, y)
        boot_ci = cluster_bootstrap_ci(
            source_ids=src_ids,
            probs=cal_probs,
            labels=y,
            threshold=fcal.image_threshold,
            n_boot=2000,
        )

        # Effective confidence incorporating mean pixel reliability where learned head exists
        confs = []
        for r, p_val in zip(eval_items, cal_probs):
            rmap = r["detectors"][det_id]["reliability_map"]
            rel_w = float(np.mean(rmap)) if rmap is not None else 0.75
            confs.append(abs(float(p_val) - 0.5) * 2.0 * rel_w)
        rc = compute_risk_coverage_aurc(cal_probs, y, fcal.image_threshold, confidences=np.asarray(confs))

        pos_maps = [r["detectors"][det_id]["anomaly_map"] for r in eval_items if r["y_img"] == 1 and r["gt_mask"] is not None]
        pos_masks = [r["gt_mask"] for r in eval_items if r["y_img"] == 1 and r["gt_mask"] is not None]
        px_metrics = _compute_pixel_metrics(pos_maps, pos_masks, fcal.pixel_threshold)

        neg_alarm_fracs = [
            float(np.mean(r["detectors"][det_id]["anomaly_map"] >= fcal.pixel_threshold))
            for r in eval_items if r["y_img"] == 0
        ]
        benign_edit_fprs = [
            float(p >= fcal.image_threshold)
            for r, p in zip(eval_items, cal_probs) if r["category"].startswith("benign_edit")
        ]

        # Separate evaluation on wholly synthetic category
        syn_items = [
            r for r in per_asset.values()
            if r["split"] == "pilot_eval" and r["is_fully_synthetic"] and det_id in r["detectors"]
        ]
        syn_scores = [float(fcal.apply_platt(r["detectors"][det_id]["raw_score"])) for r in syn_items]

        eval_summary[det_id] = {
            "eval_count": len(eval_items),
            "eval_cluster_count": len(set(src_ids)),
            "calibration": fcal.to_dict(),
            "image_metrics": {
                "auroc": round(auroc, 4) if auroc is not None else None,
                "auprc": round(auprc, 4) if auprc is not None else None,
                "balanced_accuracy": round(bal_acc, 4),
                "f1": round(f1, 4),
                "tpr": round(tpr, 4),
                "fpr": round(fpr, 4),
                "benign_edit_fpr": round(float(np.mean(benign_edit_fprs)), 4) if benign_edit_fprs else None,
                "ece": round(ece, 4),
                "brier": round(brier, 4),
                "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
                "cluster_bootstrap_95ci": boot_ci,
            },
            "risk_coverage": rc,
            "pixel_metrics_manipulated": px_metrics,
            "authentic_pixel_false_alarm_fraction": round(float(np.mean(neg_alarm_fracs)), 5) if neg_alarm_fracs else None,
            "fully_synthetic_separate": {
                "count": len(syn_items),
                "flagged_rate": round(float(np.mean([s >= fcal.image_threshold for s in syn_scores])), 4) if syn_scores else None,
                "mean_calibrated_score": round(float(np.mean(syn_scores)), 4) if syn_scores else None,
                "note": "Evaluated separately from pixel tampering localization; zero fabricated masks.",
            },
        }

        # Collect qualitative overlays for TruFor
        if det_id == "trufor_research":
            pol_cfg = LocalizationPolicyConfig(
                image_threshold=fcal.image_threshold,
                pixel_threshold=fcal.pixel_threshold,
                calibrated=True,
                calibration_method="platt_l2",
                platt_coef=fcal.platt_coef,
                platt_intercept=fcal.platt_intercept,
                ece=fcal.calibration_ece,
                empirical_fpr=fcal.calibration_empirical_fpr,
            )
            wanted = {"authentic", "benign_edit_jpeg", "splicing", "copy_move"}
            seen_cats: set[str] = set()
            for r in eval_items:
                if r["category"] in wanted and r["category"] not in seen_cats:
                    seen_cats.add(r["category"])
                    raw_out = r["detectors"]["trufor_research"]["raw_out"]
                    loc = analyze_passive_localization(r["canon"], raw_out, pol_cfg)
                    ov_bytes = paint_state_overlay(r["oriented_rgb"], loc.state_map)
                    import io
                    qual_examples.append(
                        {
                            "asset_id": r["asset_id"],
                            "category": r["category"],
                            "rgb": r["oriented_rgb"],
                            "gt_mask": r["gt_mask"],
                            "anom_map": loc.anomaly_map,
                            "rel_map": loc.reliability_map,
                            "cal_score": loc.calibrated_score or 0.0,
                            "decision_label": loc.decision_label,
                            "overlay_bytes": io.BytesIO(ov_bytes),
                        }
                    )

    figs = _save_benchmark_plots(eval_summary, [], qual_examples)
    out_json = OUT_DIR / "benchmark_results.json"
    out_json.write_text(
        json.dumps(
            {
                "schema_version": "cryptolens.forensics_benchmark.v1",
                "elapsed_seconds": round(time.perf_counter() - t0, 2),
                "safire_single_image_cpu_sec": round(safire_single_s, 3),
                "figures": figs,
                "detectors": eval_summary,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Benchmark completed cleanly in {time.perf_counter() - t0:.2f}s -> {out_json.relative_to(ROOT)}")
    for d, stats in eval_summary.items():
        im = stats["image_metrics"]
        pm = stats["pixel_metrics_manipulated"]
        print(f"  {d:24s} AUROC={im['auroc']} BalAcc={im['balanced_accuracy']} F1={im['f1']} BenignFPR={im['benign_edit_fpr']} PxIoU={pm['mean_iou']} PxF1={pm['pooled_pixel_f1']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
