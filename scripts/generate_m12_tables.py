"""M12-T33: Generate verified LaTeX booktabs tables and Markdown summary tables from locked JSON artifacts."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "experiments"
OUT_TEX = ROOT / "research" / "paper" / "tables_generated.tex"
OUT_MD = ROOT / "reports" / "mission-12" / "publication-tables.md"


def main() -> None:
    re_data = json.loads((EVAL / "mission-12" / "m12_sealed_reanalysis.json").read_text(encoding="utf-8"))
    e2 = json.loads((EVAL / "mission-12" / "e2_cocoglide_results.json").read_text(encoding="utf-8"))
    e3 = json.loads((EVAL / "mission-12" / "e3_moving_video_results.json").read_text(encoding="utf-8"))
    e4 = json.loads((EVAL / "mission-12" / "e4_watermark_resilience_results.json").read_text(encoding="utf-8"))
    perf = json.loads((EVAL / "mission-12" / "m12_e2e_perf_and_privacy.json").read_text(encoding="utf-8"))

    # Table 1: MVR full & matched-coverage
    t1_rows = sorted(re_data["matched_coverage_table"], key=lambda r: r["mvr_full_cohort"], reverse=True)
    tex_t1 = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Post-Hoc Confirmatory Hybrid Reanalysis Across $N=170$ Source-Disjoint Natural Clusters ($1,020$ Assets) and Matched-Coverage Slice ($n=945$ Identical Covered Items).}",
        r"\label{tab:mvr_comparators}",
        r"\small",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{@{}lrrrr@{}}",
        r"\toprule",
        r"\textbf{Method} & \textbf{Matched MVR ($n=945$)} & \textbf{95\% Cluster CI} & \textbf{Full-Cohort MVR ($N=1,020$)} & \textbf{Own Coverage} \\",
        r"\midrule",
    ]
    md_lines = [
        "# CRYPTOLENS — Publication Tables (`M12-T33`)\n",
        "## Table 1: Matched-Coverage (`n=945`) vs. Full-Cohort (`N=1,020`) MVR\n",
        "| Method | Matched MVR (`n=945`) | 95% Cluster CI | Full MVR | Own Coverage |",
        "|---|---:|---|---:|---:|",
    ]
    for r in t1_rows:
        mname = r["method"].replace("_", r"\_")
        ci = f"[{r['mvr_matched_boot_95_ci'][0]:.4f}, {r['mvr_matched_boot_95_ci'][1]:.4f}]"
        bold = r["method"] == "cryptolens_v2_nexus_abstain"
        m_cell = rf"\textbf{{{r['mvr_on_v2_covered_slice']:.4f}}}" if bold else f"{r['mvr_on_v2_covered_slice']:.4f}"
        f_cell = rf"\textbf{{{r['mvr_full_cohort']:.4f}}}" if bold else f"{r['mvr_full_cohort']:.4f}"
        name_cell = rf"\textbf{{{mname}}}" if bold else mname
        tex_t1.append(f"{name_cell} & {m_cell} & {ci} & {f_cell} & {r['own_coverage']:.4f} \\\\")
        md_lines.append(f"| `{r['method']}` | `{r['mvr_on_v2_covered_slice']:.4f}` | `{ci}` | `{r['mvr_full_cohort']:.4f}` | `{r['own_coverage']:.4f}` |")
    tex_t1.extend([r"\bottomrule", r"\end{tabular}%", r"}", r"\end{table*}", ""])

    # Table 2: External CocoGlide Localization Benchmark (M12-E2)
    e2_items = [
        ("Classical ELA+Haar (`Apache-2.0`, 60 pairs / 120 img)", e2["classical_all_120"]),
        ("TruFor Raw (`[RESEARCH-ONLY]`, 60 pairs / 120 img)", e2["trufor_raw_all_120"]),
        ("TruFor M06 Calibrated (`[RESEARCH-ONLY]`, 60 pairs / 120 img)", e2["trufor_cal_all_120"]),
        ("SAFIRE Binary (`CC-BY-4.0`, Subset: 15 pairs / 30 img)", e2["safire_permissive_subset_30"]),
        ("TruFor on Matched Subset (15 pairs / 30 img)", e2["trufor_on_safire_subset_30"]),
    ]
    tex_t2 = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{External Diffusion-Inpainting Localization Benchmark on Source-Disjoint \texttt{CocoGlide} (\texttt{M12-E2}: 60 Real/Inpainted Pairs = 120 Total Images; 15-Pair / 30-Image Subset for \texttt{SAFIRE}).}",
        r"\label{tab:cocoglide}",
        r"\scriptsize",
        r"\resizebox{\columnwidth}{!}{%",
        r"\begin{tabular}{@{}lrrrr@{}}",
        r"\toprule",
        r"\textbf{Detector (Tier / Subset)} & \textbf{AUROC} & \textbf{Pix-F1} & \textbf{Img FPR} & \textbf{ECE} \\",
        r"\midrule",
    ]
    md_lines.extend(["\n## Table 2: External `CocoGlide` Benchmark (`M12-E2`: 60 Pairs = 120 Total Images)\n", "| Detector | Pairs / Images | Image AUROC | Pixel F1 (@0.5) | Pixel IoU | Clean Img FPR (@0.61) | ECE |", "|---|---:|---:|---:|---:|---:|---:|"])
    for label, d in e2_items:
        t_lbl = label.replace("`", "").replace("_", r"\_")
        tex_t2.append(f"{t_lbl} & {d['image_auroc']:.4f} & {d['macro_tampered_pixel_f1']:.4f} & {d['clean_image_fpr_at_061']:.4f} & {d['ece']:.4f} \\\\")
        pairs_img = f"{d['n_fake']}p / {d['n_total']}i"
        md_lines.append(f"| {label} | `{pairs_img}` | `{d['image_auroc']:.4f}` | `{d['macro_tampered_pixel_f1']:.4f}` | `{d['macro_tampered_pixel_iou']:.4f}` | `{d['clean_image_fpr_at_061']:.4f}` | `{d['ece']:.4f}` |")
    tex_t2.extend([r"\bottomrule", r"\end{tabular}%", r"}", r"\end{table}", ""])

    # Table 3: End-to-End Latencies + Memory (M12-T23)
    cli = perf["cli_benchmarks"]
    stg = perf["python_pipeline_stages"]
    tex_t3 = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Offline End-to-End Runtime Latency ($N=10$ Trials) and Win32 OS Working Set (\texttt{M12-T23}).}",
        r"\label{tab:perf_win32}",
        r"\scriptsize",
        r"\resizebox{\columnwidth}{!}{%",
        r"\begin{tabular}{@{}lrrrl@{}}",
        r"\toprule",
        r"\textbf{Execution Path} & \textbf{Cold (ms)} & \textbf{Med (ms)} & \textbf{p95 (ms)} & \textbf{Notes} \\",
        r"\midrule",
        f"CLI Signed JPG (\\texttt{{fast}}) & {cli['verify_signed_jpg_fast']['cold_first_ms']:.2f} & {cli['verify_signed_jpg_fast']['median_ms']:.2f} & {cli['verify_signed_jpg_fast']['p95_ms']:.2f} & 0 net calls \\\\",
        f"CLI Signed MP4 (\\texttt{{balanced}}) & {cli['verify_signed_mp4_balanced']['cold_first_ms']:.2f} & {cli['verify_signed_mp4_balanced']['median_ms']:.2f} & {cli['verify_signed_mp4_balanced']['p95_ms']:.2f} & Pure-Rust BMFF \\\\",
        f"Classical ELA+Haar (512 px) & {stg['classical_ela_plus_noise_512px']['cold_first_ms']:.2f} & {stg['classical_ela_plus_noise_512px']['median_ms']:.2f} & {stg['classical_ela_plus_noise_512px']['p95_ms']:.2f} & Built-in \\\\",
        f"TrustMark Q Decode (CPU) & {stg['trustmark_q_decode']['cold_first_ms']:.2f} & {stg['trustmark_q_decode']['median_ms']:.2f} & {stg['trustmark_q_decode']['p95_ms']:.2f} & MIT ONNX \\\\",
        f"TruFor FP32 512px (CPU, $N=5$) & {stg['trufor_512px_onnx_cpu_research_only']['cold_first_ms']:.2f} & {stg['trufor_512px_onnx_cpu_research_only']['median_ms']:.2f} & {stg['trufor_512px_onnx_cpu_research_only']['p95_ms']:.2f} & Research-Only \\\\",
        f"TruFor FP32 Native (CPU, $N=3$) & {stg['trufor_onnx_cpu_research_only']['cold_first_ms']:.2f} & {stg['trufor_onnx_cpu_research_only']['median_ms']:.2f} & {stg['trufor_onnx_cpu_research_only']['p95_ms']:.2f} & Research-Only \\\\",
        r"\bottomrule",
        r"\end{tabular}%",
        r"}",
        r"\end{table}",
    ]

    OUT_TEX.write_text("\n".join(tex_t1 + tex_t2 + tex_t3) + "\n", encoding="utf-8")
    OUT_MD.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print("[M12-TABLES] Generated:", OUT_TEX, "and", OUT_MD)


if __name__ == "__main__":
    main()
