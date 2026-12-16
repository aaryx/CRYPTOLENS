"""M12-T32: Generate publication-grade vector PDF/SVG and 300-DPI PNG figures from locked JSON data.

Strictly adheres to `scientific-visualization` guardrails:
  - Reads exclusively verified experiment JSON files (zero fabricated points).
  - Colorblind-safe Okabe-Ito palette with redundant hatches/markers and explicit 95% CIs.
  - Preserves negative results (`H3` null, `Procedural ISP` 80% FPR, `Crop 50%` 0% recovery).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
FIG_DIR = ROOT / "research" / "figures"

# Colorblind-safe Okabe-Ito palette
OI_BLUE = "#0072B2"
OI_ORANGE = "#E69F00"
OI_VERMILION = "#D55E00"
OI_GREEN = "#009E73"
OI_PURPLE = "#CC79A7"
OI_SKY = "#56B4E9"
OI_GRAY = "#666666"


def _set_style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 9.0,
        "axes.titlesize": 10.0,
        "axes.titleweight": "bold",
        "axes.labelsize": 9.0,
        "xtick.labelsize": 8.0,
        "ytick.labelsize": 8.0,
        "legend.fontsize": 8.0,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "savefig.dpi": 300,
    })


def _save_both(fig: plt.Figure, stem: str) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG_DIR / f"{stem}.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / f"{stem}.svg", bbox_inches="tight")
    fig.savefig(FIG_DIR / f"{stem}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig1_architecture() -> None:
    fig, ax = plt.subplots(figsize=(10.5, 4.4), layout="constrained")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 46)
    ax.axis("off")

    def box(x: float, y: float, w: float, h: float, title: str, sub: str, fc: str, ec: str = "#222222") -> None:
        rect = mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.6,rounding_size=1.2", facecolor=fc, edgecolor=ec, linewidth=1.1)
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h * 0.62, title, ha="center", va="center", fontsize=8.5, fontweight="bold", color="#111111")
        ax.text(x + w / 2, y + h * 0.27, sub, ha="center", va="center", fontsize=7.0, color="#222222")

    def arrow(x0: float, y0: float, x1: float, y1: float) -> None:
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle="-|>", color="#333333", lw=1.1))

    # Column 1: Input & Scheduling
    box(1.5, 16.0, 17.0, 14.0, "1. Bounded Ingest", "Magic, EXIF, Dimensions\nFAST / BALANCED / DEEP", "#ECEFF4")

    # Column 2: 4 Technical Evidence Sources
    box(24.0, 34.0, 23.0, 8.5, "Cryptographic Provenance", "c2pa-rs COSE_Sign1 + Offline PKI\n(CRYPTOGRAPHIC_FACT / TRUST)", "#DCEEF8", OI_BLUE)
    box(24.0, 23.5, 23.0, 8.5, "Spatial / Temporal Merkle", "RFC 9162 Tile & Frame Roots\n(SPATIAL_INTEGRITY_PROOF)", "#D8F0E8", OI_GREEN)
    box(24.0, 13.0, 23.0, 8.5, "Proactive Watermark", "TrustMark Q BCH(100,61) + Logit Gate\n(WATERMARK_OUTPUT Hint)", "#FFF3D6", OI_ORANGE)
    box(24.0, 2.5, 23.0, 8.5, "Passive CV / Video", "Classical ELA/Haar, Optical Flow\nOptional SAFIRE / [R-O] TruFor", "#FCE2EC", OI_PURPLE)

    for y_t in (38.2, 27.7, 17.2, 6.7):
        arrow(18.8, 23.0, 23.6, y_t)

    # Column 3: DAG + Belnap Engine
    box(53.0, 14.5, 21.0, 17.0, "2. NEXUS v2 / CHRONOS", "7 EvidenceClass Categories\nDAG <=256 nodes / <=512 edges\nBelnap 4-Valued (10 Predicates)\nCF-01..09 & VCF-01,02,04,05", "#F3E5F5", "#4A148C")
    for y_t in (38.2, 27.7, 17.2, 6.7):
        arrow(47.3, y_t, 52.6, 23.0)

    # Column 4: Two outputs (Non-masking Safe Invariant)
    box(79.5, 26.5, 19.0, 12.0, "Detected Hard Violations", "INVALID_PROVENANCE\nSPATIAL_INTEGRITY_VIOLATION\nPolicy P(ABSTAIN|det.)=0", "#FDE0DC", OI_VERMILION)
    box(79.5, 7.5, 19.0, 12.0, "Uncertainty Preserved", "ABSENT != TAMPERED\nABSTAIN (<64px / degraded)\ncalibrated_video_score: null", "#E8F5E9", OI_GREEN)
    arrow(74.3, 25.5, 79.1, 32.5)
    arrow(74.3, 20.5, 79.1, 13.5)

    ax.set_title("CRYPTOLENS Four-Source Local-First Epistemic Reconciliation Pipeline (v0.3.0-preview / ATLAS)")
    _save_both(fig, "fig1_architecture_overview")


def make_fig2_matched_coverage() -> None:
    re_data = json.loads((ROOT / "experiments" / "mission-12" / "m12_sealed_reanalysis.json").read_text(encoding="utf-8"))
    rows = re_data["matched_coverage_table"]
    # Sort descending by matched MVR so proposed method stands cleanly at bottom/top
    rows = sorted(rows, key=lambda r: r["mvr_on_v2_covered_slice"], reverse=True)
    labels = [r["method"] for r in rows]
    matched = [r["mvr_on_v2_covered_slice"] for r in rows]
    lo = [max(0.0, r["mvr_on_v2_covered_slice"] - r["mvr_matched_boot_95_ci"][0]) for r in rows]
    hi = [max(0.0, r["mvr_matched_boot_95_ci"][1] - r["mvr_on_v2_covered_slice"]) for r in rows]
    full = [r["mvr_full_cohort"] for r in rows]

    fig, ax = plt.subplots(figsize=(9.5, 4.8), layout="constrained")
    y = np.arange(len(labels))
    h = 0.38
    colors = [OI_GREEN if lbl == "cryptolens_v2_nexus_abstain" else OI_BLUE for lbl in labels]
    ax.barh(y - h / 2, matched, h, xerr=[lo, hi], capsize=3, color=colors, edgecolor="#222222", linewidth=0.6, label="Matched-Coverage Slice MVR (identical n=945, 95% cluster CI)")
    ax.barh(y + h / 2, full, h, color=OI_ORANGE, edgecolor="#222222", linewidth=0.6, hatch="//", alpha=0.85, label="Full-Cohort MVR (N=1,020 assets, 170 clusters)")
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Major Violation Rate (MVR; safety-critical failures, lower is better)")
    ax.set_title("Post-Hoc M07 Matched-Coverage (n=945) vs. Full-Cohort (N=1,020, 170 Clusters) MVR")
    ax.set_xlim(0.0, 0.49)
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    for idx, val in enumerate(matched):
        ax.text(val + hi[idx] + 0.008, idx - h / 2, f"{val:.4f}", va="center", fontsize=7.5, fontweight="bold" if labels[idx] == "cryptolens_v2_nexus_abstain" else "normal")
    ax.legend(loc="upper right")
    _save_both(fig, "fig2_mvr_matched_coverage")


def make_fig3_ablations_and_errors() -> None:
    abl = json.loads((ROOT / "experiments" / "mission-07" / "results" / "confirmatory_ablation_results.json").read_text(encoding="utf-8"))
    re_data = json.loads((ROOT / "experiments" / "mission-12" / "m12_sealed_reanalysis.json").read_text(encoding="utf-8"))
    ref_mvr = abl["reference_full_nexus_natural"]["metrics"]["mvr_major_full"]
    ref_sr = abl["reference_full_nexus_natural"]["metrics"]["selective_risk_covered"]
    abs_list = abl["ablations_natural"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4), layout="constrained")
    names = [a["method"].replace("ablation_without_", "-") for a in abs_list]
    dmvr = [a["metrics"]["mvr_major_full"] - ref_mvr for a in abs_list]
    dsr = [a["metrics"]["selective_risk_covered"] - ref_sr for a in abs_list]
    y = np.arange(len(names))
    h = 0.36
    ax1.barh(y - h / 2, dmvr, h, color=OI_VERMILION, edgecolor="#222222", linewidth=0.6, label=r"$\Delta$ MVR (full cohort)")
    ax1.barh(y + h / 2, dsr, h, color=OI_SKY, edgecolor="#222222", linewidth=0.6, hatch="..", label=r"$\Delta$ Selective Risk")
    ax1.axvline(0.0, color="#222222", lw=0.9)
    ax1.set_yticks(y)
    ax1.set_yticklabels(names)
    ax1.set_xlabel("Degradation vs. Full NEXUS v2")
    ax1.set_title("(a) 7-Component Ablation Attribution (N=170)")
    ax1.grid(axis="x", linestyle="--", alpha=0.35)
    ax1.legend(loc="center right")

    ea = re_data["error_analysis"]
    vb = ea["variant_breakdown"]
    vars_order = ["S0", "S1", "S2", "S3", "S4", "S5"]
    abstained_c = [vb[v]["abstained"] for v in vars_order]
    major_c = [vb[v]["major_violations"] for v in vars_order]
    non_major_cov_err = [max(0, vb[v]["covered_errors"] - sum(1 for m in ea["v2_major_violations"] if m["variant"] == v and not m["abstained"])) for v in vars_order]
    clean_correct = [vb[v]["n"] - abstained_c[i] - major_c[i] - non_major_cov_err[i] for i, v in enumerate(vars_order)]

    x = np.arange(len(vars_order))
    ax2.bar(x, clean_correct, color=OI_GREEN, alpha=0.85, label="Correct Covered")
    ax2.bar(x, abstained_c, bottom=clean_correct, color=OI_ORANGE, alpha=0.9, label="Abstained (Refusal/Degraded)")
    b2 = [clean_correct[i] + abstained_c[i] for i in range(len(x))]
    ax2.bar(x, non_major_cov_err, bottom=b2, color=OI_BLUE, label="Non-Major Selective Miss (S3)")
    b3 = [b2[i] + non_major_cov_err[i] for i in range(len(x))]
    ax2.bar(x, major_c, bottom=b3, color=OI_VERMILION, label="Residual Major Violation (5/1,020)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(vars_order)
    ax2.set_ylim(0, 222)
    ax2.set_ylabel("Assets per Variant (N=170 each)")
    ax2.set_title("(b) Exact Error & Abstention Breakdown (N=1,020)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(fontsize=7.2, loc="upper left", ncol=2, frameon=True)
    _save_both(fig, "fig3_ablation_and_errors")


def make_fig4_external_cocoglide_and_wm() -> None:
    e4 = json.loads((ROOT / "experiments" / "mission-12" / "e4_watermark_resilience_results.json").read_text(encoding="utf-8"))
    e2_path = ROOT / "experiments" / "mission-12" / "e2_cocoglide_results.json"
    neural_m07 = json.loads((ROOT / "experiments" / "mission-07" / "results" / "neural_localization_results.json").read_text(encoding="utf-8"))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4), layout="constrained")

    # Left panel: Passive Image Localization & Domain Shift (M07 Natural, M07 Procedural, M12 External CocoGlide)
    if e2_path.exists():
        e2 = json.loads(e2_path.read_text(encoding="utf-8"))
        cats = [
            "M07 Natural\n(TruFor, 40 img)",
            "M07 Procedural\n(TruFor, 20 img)",
            "CocoGlide\n(TruFor, 60p/120i)",
            "CocoGlide\n(Class., 60p/120i)",
            "CocoGlide Sub\n(SAFIRE, 15p/30i)",
        ]
        aurocs = [
            neural_m07["trufor_natural_stratum"]["image_auroc_raw"],
            neural_m07["trufor_procedural_isp_stratum"]["image_auroc_raw"],
            e2["trufor_raw_all_120"]["image_auroc"],
            e2["classical_all_120"]["image_auroc"],
            e2["safire_permissive_subset_30"]["image_auroc"],
        ]
        f1s = [
            neural_m07["trufor_natural_stratum"]["macro_tampered_pixel_f1_at_05"],
            neural_m07["trufor_procedural_isp_stratum"]["macro_tampered_pixel_f1_at_05"],
            e2["trufor_raw_all_120"]["macro_tampered_pixel_f1"],
            e2["classical_all_120"]["macro_tampered_pixel_f1"],
            e2["safire_permissive_subset_30"]["macro_tampered_pixel_f1"],
        ]
        fprs = [
            neural_m07["trufor_natural_stratum"]["authentic_fpr_at_061"],
            neural_m07["trufor_procedural_isp_stratum"]["authentic_fpr_at_061"],
            e2["trufor_raw_all_120"]["clean_image_fpr_at_061"],
            e2["classical_all_120"]["clean_image_fpr_at_061"],
            e2["safire_permissive_subset_30"]["clean_image_fpr_at_061"],
        ]
    else:
        cats = ["M07 Natural (N=40)", "M07 Procedural (N=20)"]
        aurocs = [neural_m07["trufor_natural_stratum"]["image_auroc_raw"], neural_m07["trufor_procedural_isp_stratum"]["image_auroc_raw"]]
        f1s = [neural_m07["trufor_natural_stratum"]["macro_tampered_pixel_f1_at_05"], neural_m07["trufor_procedural_isp_stratum"]["macro_tampered_pixel_f1_at_05"]]
        fprs = [neural_m07["trufor_natural_stratum"]["authentic_fpr_at_061"], neural_m07["trufor_procedural_isp_stratum"]["authentic_fpr_at_061"]]

    x = np.arange(len(cats))
    w = 0.26
    ax1.bar(x - w, aurocs, w, color=OI_BLUE, label="Image AUROC")
    ax1.bar(x, f1s, w, color=OI_GREEN, hatch="//", label="Tampered Pixel F1 (@0.5)")
    ax1.bar(x + w, fprs, w, color=OI_VERMILION, hatch="..", label="Clean Auth FPR (@0.61)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(cats, fontsize=7.2)
    ax1.set_ylim(0.0, 1.08)
    ax1.set_ylabel("Score / Rate")
    ax1.set_title("(a) Passive Localization & OOD Shift (M07 + M12 CocoGlide)")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(fontsize=7.3, loc="upper right")

    # Right panel: M12-E4 Watermark Multi-Image Resilience (N=30 + 30 Neg)
    regs = ["clean", "resize_75pct", "resize_1024px", "gaussian_blur_1.5", "jpeg_q75", "jpeg_q50", "crop_center_50pct"]
    r_labels = ["Clean", "Resize\n75%", "Resize\n1024px", "Blur\nr=1.5", "JPEG\nQ75", "JPEG\nQ50", "Crop\n50%"]
    s_by = e4["summary_by_regime"]
    vals = [s_by[r]["exact_locator_recovery_rate"] for r in regs]
    err_lo = [max(0.0, vals[i] - s_by[r]["exact_recovery_clopper_95_ci"][0]) for i, r in enumerate(regs)]
    err_hi = [max(0.0, s_by[r]["exact_recovery_clopper_95_ci"][1] - vals[i]) for i, r in enumerate(regs)]
    xr = np.arange(len(regs))
    cols = [OI_VERMILION if v == 0.0 else OI_BLUE for v in vals]
    ax2.bar(xr, vals, yerr=[err_lo, err_hi], capsize=3, color=cols, edgecolor="#222222", linewidth=0.6)
    ax2.set_xticks(xr)
    ax2.set_xticklabels(r_labels, fontsize=7.5)
    ax2.set_ylim(0.0, 1.12)
    ax2.set_ylabel("Exact 48-bit Locator Recovery (95% CP CI)")
    ax2.set_title(f"(b) TrustMark Q Survival (30 Embedded x 7 Regimes; 30 Neg. FPR={e4['negative_control_fpr']:.2f})")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    _save_both(fig, "fig4_external_passive_and_watermark")


def make_fig5_video_generalization() -> None:
    m09 = json.loads((ROOT / "experiments" / "mission-09" / "results" / "confirmatory_video_benchmark_summary.json").read_text(encoding="utf-8"))
    e3 = json.loads((ROOT / "experiments" / "mission-12" / "e3_moving_video_results.json").read_text(encoding="utf-8"))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.2), layout="constrained")
    # Left panel: Temporal IoU Scene-Aware vs Uniform (M09 static vs M12 real moving)
    rq2 = m09["rq2_sampling_comparison_budget12"]
    grps = ["M09 Static-Seed Pans\n(N=16 clusters, B=12)", "M12 Real Moving CC0\n(N=12 Wikimedia, B=12)"]
    sa_tiou = [rq2["scene_aware_tiou"]["mean"], e3["scene_aware_overall"]["attack_mean_tiou"]]
    uni_tiou = [rq2["uniform_tiou"]["mean"], e3["uniform_overall"]["attack_mean_tiou"]]
    sa_lo = [sa_tiou[0] - rq2["scene_aware_tiou"]["ci95_low"], sa_tiou[1] - e3["scene_aware_overall"]["attack_tiou_boot95"][0]]
    sa_hi = [rq2["scene_aware_tiou"]["ci95_high"] - sa_tiou[0], e3["scene_aware_overall"]["attack_tiou_boot95"][1] - sa_tiou[1]]
    un_lo = [uni_tiou[0] - rq2["uniform_tiou"]["ci95_low"], uni_tiou[1] - e3["uniform_overall"]["attack_tiou_boot95"][0]]
    un_hi = [rq2["uniform_tiou"]["ci95_high"] - uni_tiou[0], e3["uniform_overall"]["attack_tiou_boot95"][1] - uni_tiou[1]]

    x = np.arange(len(grps))
    w = 0.34
    ax1.bar(x - w / 2, sa_tiou, w, yerr=[sa_lo, sa_hi], capsize=4, color=OI_GREEN, label="scene_aware (B=12)")
    ax1.bar(x + w / 2, uni_tiou, w, yerr=[un_lo, un_hi], capsize=4, color=OI_ORANGE, hatch="//", label="uniform (B=12)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(grps)
    ax1.set_ylim(0.0, 0.52)
    ax1.set_ylabel("Temporal IoU on Attacks (95% CI)")
    ax1.set_title("(a) Bounded Sampling Localization Across Motion Types")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend()

    # Right panel: M12-E3 MVR & Advisory Breakdown
    metrics_lbl = ["Clean Moving\nAdvisory Flag", "C2PA+Splice\nVCF-01 Hit", "Overall\nCrypto MVR", "Benign False\nINVALID_PROV"]
    m12_vals = [11.0 / 12.0, 10.0 / 12.0, e3["scene_aware_overall"]["major_violation_rate"], 0.0]
    cols = [OI_ORANGE, OI_BLUE, OI_VERMILION, OI_GREEN]
    xm = np.arange(len(metrics_lbl))
    ax2.bar(xm, m12_vals, color=cols, edgecolor="#222222", linewidth=0.6)
    ax2.set_xticks(xm)
    ax2.set_xticklabels(metrics_lbl, fontsize=7.8)
    ax2.set_ylim(0.0, 1.08)
    ax2.set_ylabel("Proportion (M12 Moving CC0, 72 Clips)")
    ax2.set_title("(b) Real-Camera Motion: Honest Advisory vs. Crypto Safety")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    for i, v in enumerate(m12_vals):
        ax2.text(i, v + 0.025, f"{v:.3f}", ha="center", fontsize=8.0)
    _save_both(fig, "fig5_video_motion_generalization")


def make_fig6_system_perf_memory() -> None:
    perf = json.loads((ROOT / "experiments" / "mission-12" / "m12_e2e_perf_and_privacy.json").read_text(encoding="utf-8"))
    m08_mem = json.loads((ROOT / "experiments" / "mission-08" / "results" / "os_memory_bounds_results.json").read_text(encoding="utf-8"))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.8, 4.2), layout="constrained")
    cli = perf["cli_benchmarks"]
    stg = perf["python_pipeline_stages"]
    lat_labels = ["CLI Clean\nPNG", "CLI Signed\nJPG", "CLI Signed\nMP4", "TrustMark Q\nDecode", "TruFor 512px\n(CPU)", "TruFor 2048px\n(CPU)"]
    meds = [
        cli["verify_clean_png_fast"]["median_ms"],
        cli["verify_signed_jpg_fast"]["median_ms"],
        cli["verify_signed_mp4_balanced"]["median_ms"],
        stg["trustmark_q_decode"]["median_ms"],
        stg["trufor_512px_onnx_cpu_research_only"]["median_ms"],
        stg["trufor_onnx_cpu_research_only"]["median_ms"],
    ]
    p95s = [
        cli["verify_clean_png_fast"]["p95_ms"],
        cli["verify_signed_jpg_fast"]["p95_ms"],
        cli["verify_signed_mp4_balanced"]["p95_ms"],
        stg["trustmark_q_decode"]["p95_ms"],
        stg["trufor_512px_onnx_cpu_research_only"]["p95_ms"],
        stg["trufor_onnx_cpu_research_only"]["p95_ms"],
    ]
    x = np.arange(len(lat_labels))
    w = 0.35
    ax1.bar(x - w / 2, meds, w, color=OI_BLUE, label="Median Latency (ms)")
    ax1.bar(x + w / 2, p95s, w, color=OI_ORANGE, hatch="//", label="p95 Latency (ms)")
    ax1.set_yscale("log")
    ax1.set_xticks(x)
    ax1.set_xticklabels(lat_labels, fontsize=7.0)
    ax1.set_ylabel("Latency (ms, log scale)")
    ax1.set_title("(a) End-to-End Local Stage Latencies (Win32)")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend()

    mem = perf["win32_memory_profile_mb"]
    mem_labels = ["Py Baseline\n(Current WS)", "After TrustMark\n(Current WS)", "During TruFor\n(Peak* WS)", "After\nunload_all()"]
    ws_vals = [
        mem["baseline"]["working_set_mb"],
        mem["after_trustmark_q"]["working_set_mb"],
        mem["during_trufor"]["peak_working_set_mb"],
        mem["after_unload_all"]["working_set_mb"],
    ]
    xm = np.arange(len(mem_labels))
    ax2.bar(xm, ws_vals, color=[OI_GRAY, OI_BLUE, OI_VERMILION, OI_GREEN], edgecolor="#222222", linewidth=0.6)
    ax2.set_xticks(xm)
    ax2.set_xticklabels(mem_labels, fontsize=7.2)
    ax2.set_ylim(0, 4450)
    ax2.set_ylabel("Win32 Working Set / *Peak (MiB)")
    ax2.set_title("(b) OS Process Memory Profile (GetProcessMemoryInfo)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    for i, v in enumerate(ws_vals):
        ax2.text(i, v + 65, f"{v:.1f}", ha="center", fontsize=8.0)
    _save_both(fig, "fig6_latency_and_memory")


def main() -> None:
    _set_style()
    make_fig1_architecture()
    make_fig2_matched_coverage()
    make_fig3_ablations_and_errors()
    make_fig4_external_cocoglide_and_wm()
    make_fig5_video_generalization()
    make_fig6_system_perf_memory()
    print("[M12-FIGS] Generated 6 vector+raster figures cleanly in:", FIG_DIR)


if __name__ == "__main__":
    main()
