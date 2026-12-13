"""Generate Mission 08 scientific comparison charts strictly from measured JSON logs."""

from __future__ import annotations

import json
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[3]
RES_DIR = ROOT / "experiments" / "mission-08" / "results"
PLOTS_DIR = ROOT / "experiments" / "mission-08" / "plots"


def main() -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    m_bench = json.loads((RES_DIR / "model_and_memory_results.json").read_text(encoding="utf-8"))
    os_mem = json.loads((RES_DIR / "os_memory_bounds_results.json").read_text(encoding="utf-8"))["profiles"]
    br = json.loads((RES_DIR / "browser_wasm_webgpu_results.json").read_text(encoding="utf-8"))["browser_runs"]

    workers = m_bench["isolated_worker_benchmarks"]
    # Extract Chrome COOP/COEP TrustMark WASM medians
    coop_run = next(r for r in br if r["label"] == "headless_coop_coep_isolated")
    br_no_reuse = statistics.median(coop_run["modelAudit"]["benchNoReuse"]["providers"]["wasm"]["warmLatenciesMs"])
    br_reuse = statistics.median(coop_run["modelAudit"]["benchReuse"]["providers"]["wasm"]["warmLatenciesMs"])

    # Fig 1: Latency comparisons (normalized speedup + ms labels)
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    ax = axes[0]
    labels_tf = ["TruFor Base\n(1T+Arena)", "TruFor Tuned\n(4T+NoArena)", "TruFor INT8\n(MatMul/Gemm)"]
    vals_tf = [
        workers["trufor_base"]["latency_stats_ms"]["median"],
        workers["trufor_tuned"]["latency_stats_ms"]["median"],
        workers["trufor_int8"]["latency_stats_ms"]["median"],
    ]
    bars = ax.bar(labels_tf, vals_tf, color=["#64748b", "#0284c7", "#16a34a"])
    ax.set_ylabel("Median Inference Latency (ms)")
    ax.set_title("TruFor (640x480 CPU) Latency Reduction")
    for b, v in zip(bars, vals_tf):
        ax.text(b.get_x() + b.get_width() / 2, v + 120, f"{v:.0f} ms", ha="center", fontsize=9)

    ax2 = axes[1]
    labels_all = ["SAFIRE Base\n(1T)", "SAFIRE Tuned\n(4T+NoArena)", "Browser ORT\nNo Reuse", "Browser ORT\nTensor Reuse"]
    vals_all = [
        workers["safire_base"]["latency_stats_ms"]["median"] / 1000.0,
        workers["safire_tuned"]["latency_stats_ms"]["median"] / 1000.0,
        br_no_reuse / 1000.0,
        br_reuse / 1000.0,
    ]
    bars2 = ax2.bar(labels_all, vals_all, color=["#64748b", "#0284c7", "#94a3b8", "#0d9488"])
    ax2.set_ylabel("Median Latency (seconds, log scale)")
    ax2.set_yscale("log")
    ax2.set_title("SAFIRE CPU & Browser TrustMark WASM")
    for b, v in zip(bars2, vals_all):
        ax2.text(b.get_x() + b.get_width() / 2, v * 1.15, f"{v*1000:.0f} ms" if v < 1 else f"{v:.2f} s", ha="center", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(PLOTS_DIR / "fig1_latency_comparison.png", dpi=150)
    plt.close(fig)

    # Fig 2: True Win32 OS Peak Working Set vs tracemalloc
    fig, ax = plt.subplots(figsize=(11, 5.2))
    prof_keys = [
        ("fast_profile_e2e", "Fast Path\n(C2PA+Class.)"),
        ("trustmark_fp32", "TrustMark Q\nFP32"),
        ("trufor_base_arena", "TruFor\nBase+Arena"),
        ("trufor_tuned_noarena", "TruFor\nNoArena"),
        ("trufor_int8_noarena", "TruFor\nINT8"),
        ("trufor_tiled_2048px", "TruFor Tiled\n(2048x1536)"),
        ("sequential_unload_tm_plus_trufor", "Seq. Unload\n(TM+TruFor)"),
        ("simultaneous_tm_plus_trufor", "Simultaneous\n(TM+TruFor)"),
        ("safire_tuned_noarena", "SAFIRE\nNoArena"),
        ("safire_base_arena", "SAFIRE\nBase+Arena"),
    ]
    x = np.arange(len(prof_keys))
    w = 0.36
    os_peaks = [os_mem[k]["os_memory"]["peak_working_set_mb"] for k, _ in prof_keys]
    py_peaks = [os_mem[k]["tracemalloc_peak_mb"] for k, _ in prof_keys]
    ax.bar(x - w / 2, os_peaks, width=w, label="Win32 OS Peak Working Set (MB)", color="#1d4ed8")
    ax.bar(x + w / 2, py_peaks, width=w, label="Python tracemalloc Peak (MB)", color="#f59e0b")
    ax.axhline(3584, color="#dc2626", linestyle="--", linewidth=1, label="Deep Research Budget (3,584 MB on 8 GB host)")
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in prof_keys], fontsize=8)
    ax.set_ylabel("Peak Memory (MB)")
    ax.set_title("True OS Peak Working Set vs. Python tracemalloc Across Profiles")
    ax.legend()
    fig.tight_layout()
    fig.savefig(PLOTS_DIR / "fig2_os_memory_bounds.png", dpi=150)
    plt.close(fig)

    # Fig 3: Speed-vs-Accuracy Pareto Frontier (TruFor & TrustMark)
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    pts = [
        ("TruFor FP32 Base (1T)", workers["trufor_base"]["latency_stats_ms"]["median"], workers["trufor_base"]["mean_pixel_f1"], "#64748b"),
        ("TruFor FP32 Tuned (4T)", workers["trufor_tuned"]["latency_stats_ms"]["median"], workers["trufor_tuned"]["mean_pixel_f1"], "#0284c7"),
        ("TruFor INT8 MatMul/Gemm", workers["trufor_int8"]["latency_stats_ms"]["median"], workers["trufor_int8"]["mean_pixel_f1"], "#16a34a"),
        ("SAFIRE CC-BY-4.0 (Tuned)", workers["safire_tuned"]["latency_stats_ms"]["median"], workers["safire_tuned"]["mean_pixel_f1"], "#9333ea"),
    ]
    for name, lat_ms, f1, col in pts:
        ax.scatter([lat_ms], [f1], s=110, color=col, label=name)
        ax.annotate(f"{name}\n({lat_ms:.0f} ms, F1={f1:.4f})", (lat_ms, f1), textcoords="offset points", xytext=(8, -6), fontsize=8)
    ax.set_xlabel("Median CPU Inference Latency (ms)")
    ax.set_ylabel("Macro Tampered Pixel F1 (Disjoint M08 Dev)")
    ax.set_ylim(0.84, 1.01)
    ax.set_xlim(4000, 19500)
    ax.set_title("Speed vs. Pixel Localization Accuracy Pareto Frontier")
    ax.grid(True, alpha=0.25)
    fig.tight_layout()
    fig.savefig(PLOTS_DIR / "fig3_pareto_speed_vs_accuracy.png", dpi=150)
    plt.close(fig)
    print(f"Generated 3 plots in {PLOTS_DIR}")


if __name__ == "__main__":
    main()
