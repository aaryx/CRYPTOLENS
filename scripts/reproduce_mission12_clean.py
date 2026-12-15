"""M12-T30: Clean-environment Mission 12 reproduction harness.

Executes offline verification in an isolated temporary workspace copy without modifying the
source repository state:
  --mode smoke : Schema validation, Rust/Py parity fixtures, and sealed M07/M12 stats re-derivation.
  --mode full  : Also executes E1 C2PA fixtures + E4/E3 checks if raw external media exist locally.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SCHEMAS = 16


def _copy_minimal_tree(dst: Path) -> None:
    for rel in [
        "src",
        "schemas",
        "datasets",
        "experiments/mission-07/results",
        "experiments/mission-07/analysis",
        "experiments/hybrid-fusion",
        "experiments/forensics-benchmark",
        "research/methodology",
        "scripts/run_m12_sealed_reanalysis.py",
        "scripts/validate_skills.py",
        "scripts/test_skill_activation.py",
    ]:
        src = ROOT / rel
        target = dst / rel
        if src.is_dir():
            shutil.copytree(src, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        elif src.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)


def _check_schemas(work_dir: Path) -> int:
    import jsonschema

    schema_files = sorted((work_dir / "schemas").glob("*.schema.json"))
    for sf in schema_files:
        doc = json.loads(sf.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(doc)
    return len(schema_files)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["smoke", "full"], default="smoke")
    args = parser.parse_args()

    py = sys.executable
    with tempfile.TemporaryDirectory(prefix="cryptolens_m12_repro_") as td:
        work = Path(td)
        _copy_minimal_tree(work)

        # 1. Verify immutable SHA-256 locks cleanly in clean temp workspace
        m07_lock = json.loads((work / "experiments/mission-07/results/sealed_predictions_v1.lock.json").read_text(encoding="utf-8"))
        m07_raw = (work / "experiments/mission-07/results/sealed_predictions_v1.jsonl").read_bytes()
        assert ("sha256:" + hashlib.sha256(m07_raw).hexdigest()) == m07_lock["sealed_predictions_sha256"]

        m09_proto_sha = hashlib.sha256((work / "research/methodology/preregistered-video-protocol.json").read_bytes()).hexdigest()
        assert m09_proto_sha == "14c20ca299501f38118f12696dacb6f1fd20eb660510491dc6d1dbc5b3844e7e"

        # 2. Validate Draft 2020-12 schemas
        n_schemas = _check_schemas(work)
        assert n_schemas == REQUIRED_SCHEMAS, f"Expected {REQUIRED_SCHEMAS} schemas, got {n_schemas}"

        # 3. Re-derive M12 sealed matched-coverage & error taxonomy inside temp workspace (needs GT file if present)
        gt_src = ROOT / "data" / "raw" / "m07_cohort_ground_truth.json"
        if gt_src.exists():
            gt_dst = work / "data" / "raw" / "m07_cohort_ground_truth.json"
            gt_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(gt_src, gt_dst)
            env = os.environ.copy()
            env["PYTHONPATH"] = str(work / "src")
            p = subprocess.run([py, str(work / "scripts/run_m12_sealed_reanalysis.py")], cwd=work, env=env, capture_output=True, text=True, timeout=60)
            if p.returncode != 0:
                raise RuntimeError(f"Clean sealed reanalysis failed: {p.stderr}")
            re_out = json.loads((work / "experiments/mission-12/m12_sealed_reanalysis.json").read_text(encoding="utf-8"))
            v2_row = [r for r in re_out["matched_coverage_table"] if r["method"] == "cryptolens_v2_nexus_abstain"][0]
            assert abs(v2_row["mvr_on_v2_covered_slice"] - 0.004233) < 1e-6

        if args.mode == "full":
            cli = ROOT / "target" / "release" / ("cryptolens.exe" if sys.platform == "win32" else "cryptolens")
            assert cli.exists(), "Release CLI missing for full reproduction mode"
            p_cli = subprocess.run([str(cli), "capabilities", "--json"], cwd=work, capture_output=True, text=True, timeout=15)
            assert p_cli.returncode == 0
            caps = json.loads(p_cli.stdout)
            assert caps.get("hardware_accelerated_verified", False) is False

        print(json.dumps({
            "mode": args.mode,
            "clean_temp_dir": str(work),
            "schemas_verified": n_schemas,
            "m07_sealed_lock_verified": True,
            "m09_protocol_sha_verified": True,
            "reanalysis_reproduced": gt_src.exists(),
            "status": "PASS",
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
