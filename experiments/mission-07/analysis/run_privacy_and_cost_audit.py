"""M07-T14 & M07-T15: Real End-to-End Privacy Isolation Audit & Hardware/Memory Benchmark.

Tests:
1. Empirical zero-network enforcement (`socket.socket` / `socket.create_connection` / `urllib.request.urlopen`
   fail-closed trap AND Rust offline C2PA check) across trusted, rogue, remote-URL, and AIA-OCSP fixtures.
2. Full `analyze_media_four_signal` cold-start (`unload_models_after_stage=True`) OS Peak RSS & Private Bytes
   via Win32 `GetProcessMemoryInfo` (`psapi`) vs Python `tracemalloc` across:
   - Classical fast profile
   - TrustMark Q + Classical profile
   - SAFIRE (CC-BY-4.0) 4-signal profile
   - TruFor ([RESEARCH-ONLY]) 4-signal profile
3. Generates localization & adversarial summary plots from `neural_localization_results.json` and
   `adversarial_sweep_results.json`.
"""

from __future__ import annotations

import json
import socket
import sys
import time
from pathlib import Path
from typing import Any
import urllib.request

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "mission-07" / "runners"))

from cache_store import measure_with_tracemalloc_and_rss
from cryptolens_ref.orchestrator import OrchestratorConfig, analyze_media_four_signal

RESULTS_DIR = ROOT / "experiments" / "mission-07" / "results"
PLOTS_DIR = ROOT / "experiments" / "mission-07" / "plots"
OUT_PRIVACY_PATH = RESULTS_DIR / "privacy_and_cost_results.json"


def audit_strict_offline_network_isolation() -> dict[str, Any]:
    """Trap any attempted Python socket/DNS/HTTP egress during 4-signal orchestration."""
    attempted_calls: list[str] = []
    orig_socket = socket.socket
    orig_getaddrinfo = socket.getaddrinfo
    orig_create_conn = socket.create_connection
    orig_urlopen = urllib.request.urlopen

    def _blocked_socket(*args: Any, **kwargs: Any) -> Any:
        # Allow AF_UNIX/AF_INET6? Block ALL outbound AF_INET/AF_INET6 TCP/UDP connections cleanly!
        attempted_calls.append(f"socket.socket({args}, {kwargs})")
        raise PermissionError("OFFLINE_STRICT_NETWORK_DENIED")

    def _blocked_getaddrinfo(*args: Any, **kwargs: Any) -> Any:
        attempted_calls.append(f"socket.getaddrinfo({args[0]!r})")
        raise PermissionError("OFFLINE_STRICT_DNS_DENIED")

    def _blocked_create_conn(*args: Any, **kwargs: Any) -> Any:
        attempted_calls.append(f"socket.create_connection({args})")
        raise PermissionError("OFFLINE_STRICT_CONNECT_DENIED")

    def _blocked_urlopen(*args: Any, **kwargs: Any) -> Any:
        attempted_calls.append(f"urllib.urlopen({args})")
        raise PermissionError("OFFLINE_STRICT_HTTP_DENIED")

    test_files = [
        ("c2pa_ocsp_official", ROOT / "data" / "raw" / "m07_c2pa_official" / "ocsp.jpg"),
        ("c2pa_cloud_remote_url_official", ROOT / "data" / "raw" / "m07_c2pa_official" / "cloud.jpg"),
        ("natural_signed_s0", sorted((ROOT / "data" / "raw" / "m07_cohort_assets").glob("*_S0_authentic.jpg"))[0]),
    ]

    socket.socket = _blocked_socket  # type: ignore[misc]
    socket.getaddrinfo = _blocked_getaddrinfo  # type: ignore[misc]
    socket.create_connection = _blocked_create_conn  # type: ignore[misc]
    urllib.request.urlopen = _blocked_urlopen  # type: ignore[misc]
    outcomes: list[dict[str, Any]] = []
    try:
        for label, fp in test_files:
            raw_b = fp.read_bytes()
            res = analyze_media_four_signal(
                raw_b,
                filename=fp.name,
                config=OrchestratorConfig(mode="offline_strict", watermark_mode="trustmark", passive_mode="classical"),
            )
            outcomes.append(
                {
                    "fixture": label,
                    "filename": fp.name,
                    "decision": res["fusion_report"]["selective_decision"]["decision"],
                    "network_egress_allowed_in_records": any(
                        r["execution_environment"]["network_egress_allowed"] for r in res["evidence_records"]
                    ),
                }
            )
    finally:
        socket.socket = orig_socket  # type: ignore[misc]
        socket.getaddrinfo = orig_getaddrinfo
        socket.create_connection = orig_create_conn
        urllib.request.urlopen = orig_urlopen

    return {
        "zero_python_socket_dns_http_calls_observed": len(attempted_calls) == 0,
        "attempted_egress_calls": attempted_calls,
        "outcomes": outcomes,
    }


def benchmark_cold_orchestrator_modes() -> list[dict[str, Any]]:
    sample_fp = sorted((ROOT / "data" / "raw" / "m07_cohort_assets").glob("*_S3_tampered_*.jpg"))[0]
    raw_b = sample_fp.read_bytes()
    profiles = [
        ("classical_fast", OrchestratorConfig(watermark_mode="none", passive_mode="classical", unload_models_after_stage=True)),
        ("classical_plus_trustmark", OrchestratorConfig(watermark_mode="trustmark", passive_mode="classical", unload_models_after_stage=True)),
        ("trufor_research_plus_trustmark", OrchestratorConfig(watermark_mode="trustmark", passive_mode="trufor", allow_research_models=True, unload_models_after_stage=True)),
        ("safire_oss_plus_trustmark", OrchestratorConfig(watermark_mode="trustmark", passive_mode="safire", allow_research_models=False, unload_models_after_stage=True)),
    ]
    rows: list[dict[str, Any]] = []
    for name, cfg in profiles:
        t0 = time.perf_counter()
        res, mem = measure_with_tracemalloc_and_rss(
            lambda c=cfg: analyze_media_four_signal(raw_b, filename=sample_fp.name, config=c)
        )
        dt = (time.perf_counter() - t0) * 1000.0
        rows.append(
            {
                "profile": name,
                "total_latency_ms": round(dt, 2),
                "decision": res["fusion_report"]["selective_decision"]["decision"],
                "stage_diagnostics": res["stage_diagnostics"],
                "python_traced_peak_mb": mem["python_traced_peak_mb"],
                "os_after_working_set_mb": mem["os_after"].get("working_set_mb"),
                "os_after_peak_working_set_mb": mem["os_after"].get("peak_working_set_mb"),
                "os_after_private_bytes_mb": mem["os_after"].get("private_bytes_mb"),
            }
        )
        print(f"[cost] {name}: {dt:.1f} ms | PeakOS={mem['os_after'].get('peak_working_set_mb')} MB | PyTrace={mem['python_traced_peak_mb']} MB", flush=True)
    return rows


def generate_additional_figures() -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    adv_p = RESULTS_DIR / "adversarial_sweep_results.json"
    if adv_p.exists():
        adv = json.loads(adv_p.read_text(encoding="utf-8"))
        regs = adv["regimes"]
        labels = [r["regime"].replace("benign_", "b:").replace("attack_", "a:").replace("trustmark_", "tm:") for r in regs]
        wm = [r["trustmark_detect_rate"] for r in regs]
        pf = [r["classical_passive_flag_rate"] for r in regs]
        x = np.arange(len(labels))
        w = 0.38
        fig, ax = plt.subplots(figsize=(12.2, 4.8))
        ax.bar(x - w / 2, wm, w, label="TrustMark Q Detection Rate", color="#1f77b4")
        ax.bar(x + w / 2, pf, w, label="Classical Passive Flag Rate", color="#ff7f0e")
        ax.set_xticks(x)
        ax.set_xticklabels(labels, rotation=32, ha="right", fontsize=8)
        ax.set_ylim(0, 1.08)
        ax.set_ylabel("Rate across N=20 Natural Clusters")
        ax.set_title("M07-T09 Transformation & Attack Sweep: TrustMark Q Survival vs Passive Flagging")
        ax.legend(fontsize=8.5)
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        fig.tight_layout()
        fig.savefig(PLOTS_DIR / "fig4_adversarial_robustness.png", dpi=170)
        plt.close(fig)

    neu_p = RESULTS_DIR / "neural_localization_results.json"
    if neu_p.exists():
        neu = json.loads(neu_p.read_text(encoding="utf-8"))
        nat = neu["trufor_natural_stratum"]
        proc = neu["trufor_procedural_isp_stratum"]
        fig, ax = plt.subplots(figsize=(8.6, 4.6))
        cats = ["Authentic Raw Mean", "Tampered Raw Mean", "Auth FPR @0.61", "Image AUROC (Cal)", "ECE (Cal M06 v2)"]
        nat_v = [nat["authentic_raw_mean"], nat["tampered_raw_mean"], nat["authentic_fpr_at_061"], nat["image_auroc_calibrated"], nat["ece_calibrated_m06_v2"]]
        proc_v = [proc["authentic_raw_mean"], proc["tampered_raw_mean"], proc["authentic_fpr_at_061"], proc["image_auroc_calibrated"], proc["ece_calibrated_m06_v2"]]
        x = np.arange(len(cats))
        w = 0.36
        ax.bar(x - w / 2, nat_v, w, label=f"Natural Photography (N={nat['n_images']})", color="#2ca02c")
        ax.bar(x + w / 2, proc_v, w, label=f"Procedural ISP Control (N={proc['n_images']})", color="#9467bd")
        ax.set_xticks(x)
        ax.set_xticklabels(cats, rotation=18, ha="right", fontsize=8.5)
        ax.set_ylim(0, 1.08)
        ax.set_ylabel("Metric Value")
        ax.set_title("M07-T13 Research-Only TruFor Domain Stratum Separation (Natural vs Procedural ISP)")
        ax.legend(fontsize=8.5)
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        fig.tight_layout()
        fig.savefig(PLOTS_DIR / "fig5_passive_stratum_localization.png", dpi=170)
        plt.close(fig)


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    priv = audit_strict_offline_network_isolation()
    costs = benchmark_cold_orchestrator_modes()
    generate_additional_figures()
    out = {
        "schema_version": "cryptolens.m07_privacy_and_cost.v1",
        "privacy_audit": priv,
        "orchestrator_cost_profiles": costs,
    }
    OUT_PRIVACY_PATH.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"zero_network_egress": priv["zero_python_socket_dns_http_calls_observed"], "profiles": len(costs)}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
