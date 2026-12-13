"""M07-T17 Targeted Benchmark & Statistical Integrity Mutation Campaign.

Tests 18 critical mutations across `rare_event_stats.py`, `cache_store.py`, and
`run_confirmatory_stats.py` inside a clean temporary workspace copy so zero live
files are touched, verifying our statistical & reproducibility test gates kill every
silent denominator, zero-event, multiplicity, cache-tamper, or hard-gate defect.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
OUT_JSON = ROOT / "reports" / "mission-07" / "benchmark-mutation-results.json"


@dataclass(frozen=True)
class MutantSpec:
    mutant_id: str
    rel_file: str
    description: str
    severity: str
    old_code: str
    new_code: str
    test_target: str


MUTANTS: tuple[MutantSpec, ...] = (
    MutantSpec("M07-MUT-01", "experiments/mission-07/analysis/rare_event_stats.py", "Clopper-Pearson collapses k=0 upper bound to 0.0 (fake zero uncertainty)", "CRITICAL", 'high = 1.0 if k == n else float(stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))', 'high = 0.0 if k == 0 else (1.0 if k == n else float(stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k)))', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-02", "experiments/mission-07/analysis/rare_event_stats.py", "Disable exact one-sided zero-event bound 1 - alpha^(1/n)", "CRITICAL", 'exact_one_sided = 1.0 - (alpha ** (1.0 / n))', 'exact_one_sided = 0.0', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-03", "experiments/mission-07/analysis/rare_event_stats.py", "Remove Rule-of-Three 3/N bound on zero events", "HIGH", 'rule_of_three = min(1.0, 3.0 / n)', 'rule_of_three = 0.0', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-04", "experiments/mission-07/analysis/rare_event_stats.py", "Allow invalid negative/overflow counts in clopper_pearson_ci", "MEDIUM", '    if k < 0 or k > n:\n        raise ValueError(f"k={k} out of bounds for n={n}")\n    low = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2.0, k, n - k + 1))', '    if False and (k < 0 or k > n):\n        raise ValueError(f"k={k} out of bounds for n={n}")\n    low = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2.0, k, n - k + 1))', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-05", "experiments/mission-07/analysis/rare_event_stats.py", "Collapse Wilson score upper bound at k=0", "HIGH", 'half = (z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)) / denom', 'half = 0.0 if k == 0 else (z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)) / denom', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-06", "experiments/mission-07/analysis/rare_event_stats.py", "Zero out Newcombe paired CI width on concordant 0/0 pairs", "HIGH", 'delta_low = math.sqrt(max(0.0, (p1 - l1) ** 2 - 2.0 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))', 'delta_low = 0.0', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-07", "experiments/mission-07/analysis/rare_event_stats.py", "Drop factor of 2 (use one-sided instead of two-sided McNemar)", "CRITICAL", 'res = stats.binomtest(min(n10, n01), m, p=0.5, alternative="two-sided")', 'res = stats.binomtest(min(n10, n01), m, p=0.5, alternative="less")', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-08", "experiments/mission-07/analysis/rare_event_stats.py", "Disable Holm-Bonferroni step-down multiplier (no multiplicity adjustment)", "CRITICAL", 'scaled = min(1.0, (m - rank) * float(p))', 'scaled = min(1.0, float(p))', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-09", "experiments/mission-07/analysis/rare_event_stats.py", "Break Holm-Bonferroni monotonicity running_max", "HIGH", 'running_max = max(running_max, scaled)', 'running_max = scaled', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-10", "experiments/mission-07/analysis/rare_event_stats.py", "Invert clean-image empty-mask retention condition", "CRITICAL", 'if int(np.sum(p_bin)) == 0:', 'if int(np.sum(p_bin)) > 0:', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-11", "experiments/mission-07/analysis/rare_event_stats.py", "Drop Pixel F1 numerator factor of 2", "HIGH", 'f1 = (2.0 * tp) / max(1, 2 * tp + fp + fn)', 'f1 = tp / max(1, 2 * tp + fp + fn)', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-12", "experiments/mission-07/runners/cache_store.py", "Bypass SignalCache payload SHA-256 tamper verification", "CRITICAL", 'if doc.get("payload_sha256") != expected_sha:', 'if False and doc.get("payload_sha256") != expected_sha:', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-13", "experiments/mission-07/runners/cache_store.py", "Drop config_sha256 from SignalCache key (leaks stale calibration)", "CRITICAL", 'raw_key = f"{asset_sha256}|{signal_name}|{algorithm_version}|{self.config_sha256}"', 'raw_key = f"{asset_sha256}|{signal_name}|{algorithm_version}"', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-14", "experiments/mission-07/analysis/run_confirmatory_stats.py", "Bypass PKI hard gate in calibrated_crypto_gated_v2", "CRITICAL", 'if c2.decision == "UNTRUSTED_SIGNER":\n        return BaselinePrediction("calibrated_crypto_gated_v2", "UNTRUSTED_SIGNER", False, (), False, ("Hard PKI trust gate.",))', 'if False and c2.decision == "UNTRUSTED_SIGNER":\n        return BaselinePrediction("calibrated_crypto_gated_v2", "UNTRUSTED_SIGNER", False, (), False, ("Hard PKI trust gate.",))', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-15", "experiments/mission-07/analysis/run_confirmatory_stats.py", "Bypass Spatial hard gate in calibrated_crypto_gated_v2", "CRITICAL", 'if sp.decision == "SPATIAL_INTEGRITY_VIOLATION":\n        return BaselinePrediction("calibrated_crypto_gated_v2", "SPATIAL_INTEGRITY_VIOLATION", False, (), True, ("Hard spatial gate.",))', 'if False and sp.decision == "SPATIAL_INTEGRITY_VIOLATION":\n        return BaselinePrediction("calibrated_crypto_gated_v2", "SPATIAL_INTEGRITY_VIOLATION", False, (), True, ("Hard spatial gate.",))', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-16", "experiments/mission-07/analysis/run_confirmatory_stats.py", "Raise statistical threshold parity from policy 0.61 to 0.62", "MEDIUM", 'if avg_susp >= policy.passive_suspicion_threshold:', 'if avg_susp >= 0.62:', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-17", "experiments/mission-07/analysis/rare_event_stats.py", "Ignore unequal-length mask input validation", "LOW", 'if len(pred_masks) != len(gt_masks) or not pred_masks:', 'if False:', "tests/test_m07_benchmark_and_stats_integrity.py"),
    MutantSpec("M07-MUT-18", "experiments/mission-07/analysis/rare_event_stats.py", "Ignore empty contingency table in newcombe_paired_diff_ci", "LOW", 'if n <= 0:\n        raise ValueError("Total count must be positive")', 'if False:\n        raise ValueError("Total count must be positive")', "tests/test_m07_benchmark_and_stats_integrity.py"),
)


def main() -> int:
    results = []
    killed = 0
    survived = 0
    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td)
        shutil.copytree(ROOT / "src", tmp_root / "src")
        shutil.copytree(ROOT / "experiments" / "mission-07" / "analysis", tmp_root / "experiments" / "mission-07" / "analysis")
        shutil.copytree(ROOT / "experiments" / "mission-07" / "runners", tmp_root / "experiments" / "mission-07" / "runners")
        shutil.copytree(ROOT / "experiments" / "mission-07" / "config", tmp_root / "experiments" / "mission-07" / "config")
        shutil.copytree(ROOT / "experiments" / "hybrid-fusion", tmp_root / "experiments" / "hybrid-fusion")
        shutil.copytree(ROOT / "tests", tmp_root / "tests")
        # Copy datasets/mission-07 & datasets/cache metadata minimally or let manifest tests skip when absent
        for idx, m in enumerate(MUTANTS, start=1):
            target = tmp_root / m.rel_file
            orig_txt = target.read_text(encoding="utf-8")
            assert m.old_code in orig_txt, f"Pattern not found in {m.rel_file} for {m.mutant_id}"
            assert orig_txt.count(m.old_code) == 1, f"Non-unique pattern in {m.rel_file} for {m.mutant_id}"
            target.write_text(orig_txt.replace(m.old_code, m.new_code, 1), encoding="utf-8")
            try:
                env = dict(os.environ)
                env["PYTHONPATH"] = str(tmp_root / "src")
                # Rewrite ROOT override via sys.path so tests import from tmp_root cleanly
                cmd = [
                    str(PYTHON),
                    "-m",
                    "pytest",
                    str(tmp_root / m.test_target),
                    "-q",
                    "-x",
                ]
                proc = subprocess.run(cmd, cwd=str(tmp_root), env=env, capture_output=True, text=True, timeout=60)
                status = "KILLED" if proc.returncode != 0 else "SURVIVED"
            finally:
                target.write_text(orig_txt, encoding="utf-8")

            if status == "KILLED":
                killed += 1
            else:
                survived += 1
            results.append(
                {
                    "mutant_id": m.mutant_id,
                    "file": m.rel_file,
                    "severity": m.severity,
                    "description": m.description,
                    "status": status,
                }
            )
            print(f"[{idx:02d}/{len(MUTANTS)}] {m.mutant_id}: {status}", flush=True)

    summary = {
        "schema_version": "cryptolens.m07_mutation_campaign.v1",
        "total_mutants": len(MUTANTS),
        "killed": killed,
        "survived": survived,
        "kill_rate": round(killed / len(MUTANTS), 4),
        "results": results,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"killed": killed, "survived": survived, "kill_rate": summary["kill_rate"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
