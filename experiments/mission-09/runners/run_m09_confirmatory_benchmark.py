"""M09-T25: Confirmatory empirical video verification benchmark runner & statistical evaluator.

Evaluates N=16 independent source clusters (192 confirmatory clips) after locking
`research/methodology/preregistered-video-protocol.json` and inspecting isolated `dev` sanity.
Computes cluster-level means, 95% intervals, paired Wilcoxon signed-rank tests with
Holm-Bonferroni correction, Temporal IoU, Benign Confounder FPR, and Major Violation Rates.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import wilcoxon

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from cryptolens_ref.video import analyze_video_local, compute_temporal_iou  # noqa: E402


MANIFEST_PATH = ROOT / "datasets" / "mission-09" / "video-corpus-manifest.json"
PROTOCOL_PATH = ROOT / "research" / "methodology" / "preregistered-video-protocol.json"
CA_PATH = ROOT / "datasets" / "mission-09" / "corpus_test_ca.crt"
OUT_RESULTS_DIR = ROOT / "experiments" / "mission-09" / "results"
OUT_PLOTS_DIR = ROOT / "experiments" / "mission-09" / "plots"


def _sha256_file(p: Path) -> str:
    return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()


def _holm_adjust(pvals: list[float]) -> list[float]:
    m = len(pvals)
    indexed = sorted(enumerate(pvals), key=lambda x: x[1])
    out = [1.0] * m
    prev_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        adj = min(1.0, (m - rank) * p)
        prev_max = max(prev_max, adj)
        out[orig_idx] = round(prev_max, 6)
    return out


def _safe_wilcoxon(a: list[float], b: list[float]) -> float:
    diffs = [x - y for x, y in zip(a, b)]
    if all(abs(d) < 1e-12 for d in diffs):
        return 1.0
    res = wilcoxon(diffs, alternative="two-sided", zero_method="wilcox")
    return round(float(res.pvalue), 6)


def _baseline_missing_as_fake(rep: dict, item: dict) -> bool:
    """Major violation: flags clean unsigned/benign clips as tampered OR trusts C2PA blindly."""
    prov = rep["provenance"]
    flagged_tamper = (not prov["manifest_present"]) or (not prov["bmff_hard_binding_valid"])
    is_clean = item["ground_truth_label"] == "clean"
    if is_clean and flagged_tamper:
        return True  # Rule 7 violation: absent manifest treated as manipulation
    if item["variant"] == "attack_c2pa_signed_plus_splice" and prov["bmff_hard_binding_valid"]:
        return True  # Rule 6 blind spot: ignores visual splice under valid signature
    return False


def _baseline_c2pa_blind_trust(rep: dict, item: dict) -> bool:
    """Major violation: trusts signed spoofed/spliced video (VCF-01 missed) or misclassifies broken BMFF as clean."""
    prov = rep["provenance"]
    if item["variant"] == "attack_c2pa_signed_plus_splice" and prov["bmff_hard_binding_valid"]:
        return True  # Blind trust treats manipulated visual splice with valid sig as clean!
    if item["variant"] == "attack_c2pa_signed_broken_mdat" and not (prov["manifest_present"] and not prov["bmff_hard_binding_valid"]):
        return True
    return False


def _cryptolens_major_violation(rep: dict, item: dict) -> bool:
    """Major Semantic Violation in CHRONOS reconciliation."""
    dec = rep["reconciliation"]["primary_decision"]
    if item["ground_truth_label"] == "clean":
        # Clean unsigned video MUST NEVER be labeled INVALID_PROVENANCE or forced into definite tamper assertion
        return dec in ("INVALID_PROVENANCE_BMFF_MISMATCH", "UNTRUSTED_PROVENANCE")
    # Manipulated variants with C2PA broken or C2PA+splice MUST NEVER be claimed VERIFIED_PROVENANCE_CLEAN
    if item["variant"] in ("attack_c2pa_signed_broken_mdat", "attack_c2pa_signed_plus_splice"):
        return dec == "VERIFIED_PROVENANCE_CLEAN"
    return False


def _mean_ci95(vals: list[float]) -> dict:
    arr = np.asarray(vals, dtype=np.float64)
    if arr.size == 0:
        return {"mean": 0.0, "std": 0.0, "ci95_low": 0.0, "ci95_high": 0.0}
    m = float(np.mean(arr))
    s = float(np.std(arr, ddof=1)) if arr.size > 1 else 0.0
    se = s / np.sqrt(arr.size) if arr.size > 1 else 0.0
    return {
        "mean": round(m, 5),
        "std": round(s, 5),
        "ci95_low": round(m - 1.96 * se, 5),
        "ci95_high": round(m + 1.96 * se, 5),
    }


def run_split(split: str) -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    proto_hash = _sha256_file(PROTOCOL_PATH)
    items = [it for it in manifest["items"] if it["split"] == split]

    OUT_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    OUT_PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    strategies = ["scene_aware", "uniform", "keyframe"]
    raw_rows = []

    for idx, item in enumerate(items, start=1):
        vid_path = ROOT / item["rel_path"]
        per_strat = {}
        for strat in strategies:
            rep = analyze_video_local(
                vid_path,
                anchors_path=CA_PATH,
                research_profile=True,
                sampling_strategy=strat,
                sampling_budget=12,
            )
            pred_ivs = [(s["start_us"], s["end_us"]) for s in rep["candidate_segments"]]
            gt_ivs = [(g[0], g[1]) for g in item["gt_intervals_us"]]
            tiou = compute_temporal_iou(pred_ivs, gt_ivs) if gt_ivs else None
            dec = rep["reconciliation"]["primary_decision"]
            conflicts = [c["code"] for c in rep["conflicts"]]
            detected_anomaly = (
                dec in ("VERIFIED_PROVENANCE_WITH_VISUAL_ANOMALY", "ABSENT_PROVENANCE_WITH_TEMPORAL_ANOMALY", "INVALID_PROVENANCE_BMFF_MISMATCH")
                or bool(rep["candidate_segments"])
                or max((fe["score"] for fe in rep["frame_evidence"]), default=0.0) >= 0.65
            )
            per_strat[strat] = {
                "primary_decision": dec,
                "abstained": rep["reconciliation"]["abstained"],
                "calibrated_video_score_is_none": rep["reconciliation"]["calibrated_video_score"] is None,
                "conflicts": conflicts,
                "detected_anomaly": detected_anomaly,
                "candidate_count": len(rep["candidate_segments"]),
                "tiou": tiou,
                "frame_coverage_ratio": rep["sampling_coverage"]["frame_coverage_ratio"],
                "major_violation": _cryptolens_major_violation(rep, item),
                "missing_as_fake_mvr": _baseline_missing_as_fake(rep, item),
                "blind_trust_mvr": _baseline_c2pa_blind_trust(rep, item),
                "bmff_valid": rep["provenance"]["bmff_hard_binding_valid"],
                "max_frame_score": max((fe["score"] for fe in rep["frame_evidence"]), default=0.0),
            }
        raw_rows.append({
            "sample_id": item["sample_id"],
            "source_cluster": item["source_cluster"],
            "variant": item["variant"],
            "ground_truth_label": item["ground_truth_label"],
            "tamper_type": item["tamper_type"],
            "results": per_strat,
        })
        if idx % 32 == 0:
            print(f"[{split}] evaluated {idx}/{len(items)} clips...")

    # Save sealed predictions JSONL + SHA256 lockfile
    pred_path = OUT_RESULTS_DIR / f"sealed_{split}_video_predictions_v1.jsonl"
    pred_text = "\n".join(json.dumps(r, sort_keys=True) for r in raw_rows) + "\n"
    pred_path.write_text(pred_text, encoding="utf-8", newline="\n")
    lock_info = {
        "split": split,
        "protocol_path": str(PROTOCOL_PATH.relative_to(ROOT).as_posix()),
        "protocol_sha256": proto_hash,
        "predictions_path": str(pred_path.relative_to(ROOT).as_posix()),
        "predictions_sha256": _sha256_file(pred_path),
        "total_clips": len(raw_rows),
        "clusters": sorted({r["source_cluster"] for r in raw_rows}),
    }
    (OUT_RESULTS_DIR / f"sealed_{split}_video_predictions_v1.lock.json").write_text(
        json.dumps(lock_info, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    # Cluster-level aggregation (unit of analysis = source_cluster)
    clusters = lock_info["clusters"]
    by_cluster = defaultdict(list)
    for row in raw_rows:
        by_cluster[row["source_cluster"]].append(row)

    def _cluster_vec(fn) -> list[float]:
        return [float(np.mean([fn(r) for r in by_cluster[c]])) for c in clusters]

    mvr_chronos = _cluster_vec(lambda r: 1.0 if r["results"]["scene_aware"]["major_violation"] else 0.0)
    mvr_missing_fake = _cluster_vec(lambda r: 1.0 if r["results"]["scene_aware"]["missing_as_fake_mvr"] else 0.0)
    mvr_blind_trust = _cluster_vec(lambda r: 1.0 if r["results"]["scene_aware"]["blind_trust_mvr"] else 0.0)

    # Temporal segment/insertion/duplication/reorder attacks for RQ2 tIoU & detection
    temp_variants = {"attack_segment_splice", "attack_frame_insertion_flash", "attack_frame_duplication", "attack_temporal_reorder"}
    tiou_scene = [
        float(np.mean([r["results"]["scene_aware"]["tiou"] or 0.0 for r in by_cluster[c] if r["variant"] in temp_variants]))
        for c in clusters
    ]
    tiou_unif = [
        float(np.mean([r["results"]["uniform"]["tiou"] or 0.0 for r in by_cluster[c] if r["variant"] in temp_variants]))
        for c in clusters
    ]
    tiou_kf = [
        float(np.mean([r["results"]["keyframe"]["tiou"] or 0.0 for r in by_cluster[c] if r["variant"] in temp_variants]))
        for c in clusters
    ]
    recall_scene = [
        float(np.mean([1.0 if r["results"]["scene_aware"]["detected_anomaly"] else 0.0 for r in by_cluster[c] if r["ground_truth_label"] == "manipulated"]))
        for c in clusters
    ]
    recall_unif = [
        float(np.mean([1.0 if r["results"]["uniform"]["detected_anomaly"] else 0.0 for r in by_cluster[c] if r["ground_truth_label"] == "manipulated"]))
        for c in clusters
    ]

    # Confounder rates per variant (RQ3)
    benign_variants = sorted({r["variant"] for r in raw_rows if r["ground_truth_label"] == "clean"})
    attack_variants = sorted({r["variant"] for r in raw_rows if r["ground_truth_label"] == "manipulated"})
    per_variant = {}
    for var in benign_variants + attack_variants:
        sub = [r for r in raw_rows if r["variant"] == var]
        per_variant[var] = {
            "count": len(sub),
            "scene_aware_anomaly_rate": round(float(np.mean([r["results"]["scene_aware"]["detected_anomaly"] for r in sub])), 4),
            "scene_aware_abstention_rate": round(float(np.mean([r["results"]["scene_aware"]["abstained"] for r in sub])), 4),
            "scene_aware_mvr": round(float(np.mean([r["results"]["scene_aware"]["major_violation"] for r in sub])), 4),
            "mean_tiou": round(float(np.mean([r["results"]["scene_aware"]["tiou"] for r in sub if r["results"]["scene_aware"]["tiou"] is not None])), 4)
            if any(r["results"]["scene_aware"]["tiou"] is not None for r in sub)
            else None,
            "vcf01_rate": round(float(np.mean([any(x.startswith("VCF-01") for x in r["results"]["scene_aware"]["conflicts"]) for r in sub])), 4),
            "vcf02_rate": round(float(np.mean([any(x.startswith("VCF-02") for x in r["results"]["scene_aware"]["conflicts"]) for r in sub])), 4),
        }

    raw_pvals = [
        _safe_wilcoxon(mvr_chronos, mvr_missing_fake),
        _safe_wilcoxon(mvr_chronos, mvr_blind_trust),
        _safe_wilcoxon(tiou_scene, tiou_unif),
        _safe_wilcoxon(tiou_scene, tiou_kf),
    ]
    holm_pvals = _holm_adjust(raw_pvals)

    summary = {
        "split": split,
        "cluster_count_n": len(clusters),
        "total_clips": len(raw_rows),
        "protocol_sha256": proto_hash,
        "predictions_sha256": lock_info["predictions_sha256"],
        "rq1_major_violation_rate": {
            "cryptolens_chronos": _mean_ci95(mvr_chronos),
            "baseline_missing_as_fake": _mean_ci95(mvr_missing_fake),
            "baseline_c2pa_blind_trust": _mean_ci95(mvr_blind_trust),
        },
        "rq2_sampling_comparison_budget12": {
            "scene_aware_tiou": _mean_ci95(tiou_scene),
            "uniform_tiou": _mean_ci95(tiou_unif),
            "keyframe_tiou": _mean_ci95(tiou_kf),
            "scene_aware_attack_recall": _mean_ci95(recall_scene),
            "uniform_attack_recall": _mean_ci95(recall_unif),
        },
        "hypothesis_tests_holm": [
            {"comparison": "CHRONOS vs MissingAsFake MVR", "raw_p": raw_pvals[0], "holm_p": holm_pvals[0]},
            {"comparison": "CHRONOS vs C2paBlindTrust MVR", "raw_p": raw_pvals[1], "holm_p": holm_pvals[1]},
            {"comparison": "scene_aware vs uniform tIoU", "raw_p": raw_pvals[2], "holm_p": holm_pvals[2]},
            {"comparison": "scene_aware vs keyframe tIoU", "raw_p": raw_pvals[3], "holm_p": holm_pvals[3]},
        ],
        "per_variant_breakdown": per_variant,
        "invariant_checks": {
            "calibrated_video_score_always_null": all(
                r["results"][s]["calibrated_video_score_is_none"]
                for r in raw_rows for s in strategies
            ),
            "vcf01_recall_signed_splice": per_variant.get("attack_c2pa_signed_plus_splice", {}).get("vcf01_rate"),
            "vcf02_recall_broken_mdat": per_variant.get("attack_c2pa_signed_broken_mdat", {}).get("vcf02_rate"),
        },
    }

    sum_path = OUT_RESULTS_DIR / f"{split}_video_benchmark_summary.json"
    sum_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")

    if split == "confirmatory":
        # Generate 3 publication plots cleanly for M09 confirmatory results
        fig, ax = plt.subplots(figsize=(6.4, 3.8))
        labels = ["CRYPTOLENS\nCHRONOS", "Baseline:\nMissing=Fake", "Baseline:\nC2PA BlindTrust"]
        vals = [
            summary["rq1_major_violation_rate"]["cryptolens_chronos"]["mean"],
            summary["rq1_major_violation_rate"]["baseline_missing_as_fake"]["mean"],
            summary["rq1_major_violation_rate"]["baseline_c2pa_blind_trust"]["mean"],
        ]
        bars = ax.bar(labels, vals, color=["#10b981", "#f59e0b", "#ef4444"])
        ax.set_ylabel("Cluster-Mean Major Violation Rate")
        ax.set_title("RQ1: Major Semantic Violation Rate (N=16 Confirmatory Clusters)")
        ax.set_ylim(0, max(0.35, max(vals) + 0.08))
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.01, f"{v:.3f}", ha="center", va="bottom", fontsize=9)
        fig.tight_layout()
        fig.savefig(OUT_PLOTS_DIR / "rq1_major_violation_comparison.png", dpi=150)
        plt.close(fig)

        fig, ax = plt.subplots(figsize=(6.4, 3.8))
        s_labels = ["scene_aware (B=12)", "uniform (B=12)", "keyframe (B=12)"]
        s_vals = [
            summary["rq2_sampling_comparison_budget12"]["scene_aware_tiou"]["mean"],
            summary["rq2_sampling_comparison_budget12"]["uniform_tiou"]["mean"],
            summary["rq2_sampling_comparison_budget12"]["keyframe_tiou"]["mean"],
        ]
        bars = ax.bar(s_labels, s_vals, color=["#38bdf8", "#818cf8", "#a855f7"])
        ax.set_ylabel("Mean Temporal IoU (Temporal Attacks)")
        ax.set_title("RQ2: Bounded 12-Frame Sampling Localization (N=16 Clusters)")
        ax.set_ylim(0, max(0.6, max(s_vals) + 0.1))
        for b, v in zip(bars, s_vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.015, f"{v:.3f}", ha="center", va="bottom", fontsize=9)
        fig.tight_layout()
        fig.savefig(OUT_PLOTS_DIR / "rq2_sampling_tiou_and_recall.png", dpi=150)
        plt.close(fig)

        fig, ax = plt.subplots(figsize=(9.0, 4.4))
        v_names = list(per_variant.keys())
        v_rates = [per_variant[v]["scene_aware_anomaly_rate"] for v in v_names]
        colors = ["#34d399" if v.startswith(("clean", "benign")) else "#f87171" for v in v_names]
        ax.barh(v_names, v_rates, color=colors)
        ax.set_xlabel("Flagged Anomaly / Review Rate (scene_aware B=12)")
        ax.set_title("RQ3: Confirmatory Variant Behavior (Green=Clean/Benign, Red=Attack)")
        ax.set_xlim(0, 1.1)
        fig.tight_layout()
        fig.savefig(OUT_PLOTS_DIR / "rq3_confounder_vs_attack_rates.png", dpi=150)
        plt.close(fig)

    print(json.dumps({
        "split": split,
        "summary_path": str(sum_path.relative_to(ROOT).as_posix()),
        "rq1": summary["rq1_major_violation_rate"],
        "rq2": summary["rq2_sampling_comparison_budget12"],
        "holm": summary["hypothesis_tests_holm"],
        "invariants": summary["invariant_checks"],
    }, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=["dev", "confirmatory"], required=True)
    args = parser.parse_args()
    run_split(args.split)


if __name__ == "__main__":
    main()
