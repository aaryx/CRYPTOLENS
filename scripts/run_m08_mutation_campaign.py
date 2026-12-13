"""M08-T22 Targeted Runtime & Security Mutation Campaign.

Tests critical mutations across Rust, Python, and TypeScript runtime/security boundaries:
- Bypass model hash checks
- Misreport software WebGPU/CPU as verified hardware GPU acceleration
- Weaken bounded pixel/queue limits
- Disable job cancellation
- Conceal missing evidence / mark skipped stages as authenticity
- Weaken offline privacy / CSP enforcement

Reports executed, killed, surviving, and invalid mutants separately.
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
if not PYTHON.exists():
    PYTHON = Path(sys.executable)
OUT_JSON = ROOT / "reports" / "mission-08" / "runtime-mutation-results.json"


@dataclass(frozen=True)
class MutantSpec:
    mutant_id: str
    category: str
    ecosystem: str  # "python" | "rust" | "typescript"
    rel_file: str
    description: str
    old_code: str
    new_code: str
    command: tuple[str, ...]


MUTANTS: tuple[MutantSpec, ...] = (
    MutantSpec(
        "M08-MUT-01",
        "bypass_model_hash",
        "python",
        "src/cryptolens_ref/forensics/backend.py",
        "Bypass SHA-256 model digest verification in OfflineForensicOnnxBackend",
        "if actual_sha != expected_sha:",
        "if False and actual_sha != expected_sha:",
        (str(PYTHON), "-m", "pytest", "tests/test_forensic_runtime_security.py", "-q"),
    ),
    MutantSpec(
        "M08-MUT-02",
        "bypass_model_license",
        "python",
        "src/cryptolens_ref/forensics/backend.py",
        "Bypass research-only license opt-in block on restricted forensic model",
        'if tier == "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE" and not self.allow_research_models:',
        'if False and tier == "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE" and not self.allow_research_models:',
        (str(PYTHON), "-m", "pytest", "tests/test_forensic_runtime_security.py", "-q"),
    ),
    MutantSpec(
        "M08-MUT-03",
        "bypass_model_hash",
        "typescript",
        "web/src/model_registry.ts",
        "Bypass browser WebCrypto SHA-256 verification for ONNX model bytes",
        "ok: actualSha256 === normalizedExpected,",
        "ok: true,",
        ("node", "scripts/run_ts_security_tests.mjs"),
    ),
    MutantSpec(
        "M08-MUT-04",
        "misreport_ep",
        "rust",
        "crates/cryptolens-types/src/runtime.rs",
        "Allow SwiftShader/WARP software renderer to claim hardware_accelerated_verified=true",
        "if self.is_software_renderer && self.hardware_accelerated_verified {",
        "if false && self.is_software_renderer && self.hardware_accelerated_verified {",
        ("cargo", "test", "-p", "cryptolens-types", "--quiet"),
    ),
    MutantSpec(
        "M08-MUT-05",
        "misreport_ep",
        "python",
        "src/cryptolens_ref/runtime/capabilities.py",
        "Allow WebGPU availability without actual execution to claim hardware acceleration",
        "if self.hardware_accelerated_verified and self.outcome != CapabilityOutcome.SUCCESSFUL_EXECUTION:",
        "if False and self.hardware_accelerated_verified and self.outcome != CapabilityOutcome.SUCCESSFUL_EXECUTION:",
        (str(PYTHON), "-m", "pytest", "tests/test_m08_runtime_and_scheduler.py", "-q"),
    ),
    MutantSpec(
        "M08-MUT-06",
        "misreport_ep",
        "typescript",
        "web/src/capabilities.ts",
        "Treat Microsoft WARP D3D12 software adapter as hardware GPU",
        'if (a === "warp" || (v === "microsoft" && (d === "" || d.includes("warp")))) {',
        "if (false) {",
        ("node", "scripts/run_ts_security_tests.mjs"),
    ),
    MutantSpec(
        "M08-MUT-07",
        "weaken_resource_limits",
        "python",
        "src/cryptolens_ref/runtime/scheduler.py",
        "Disable decoded pixel cap enforcement in Python scheduler",
        "or decoded_pixels > limits.max_decoded_pixels",
        "or False",
        (str(PYTHON), "-m", "pytest", "tests/test_m08_runtime_and_scheduler.py", "-q"),
    ),
    MutantSpec(
        "M08-MUT-08",
        "weaken_resource_limits",
        "rust",
        "crates/cryptolens-policy/src/scheduler.rs",
        "Disable bounded queue depth enforcement in Rust scheduler",
        "if input.active_queue_depth >= limits.max_queue_size {",
        "if false && input.active_queue_depth >= limits.max_queue_size {",
        ("cargo", "test", "-p", "cryptolens-policy", "--quiet"),
    ),
    MutantSpec(
        "M08-MUT-09",
        "disable_cancellation",
        "python",
        "src/cryptolens_ref/runtime/scheduler.py",
        "Ignore caller cancellation flag in Python scheduler",
        "if inp.cancelled:",
        "if False and inp.cancelled:",
        (str(PYTHON), "-m", "pytest", "tests/test_m08_runtime_and_scheduler.py", "-q"),
    ),
    MutantSpec(
        "M08-MUT-10",
        "disable_cancellation",
        "typescript",
        "web/src/protocol.ts",
        "Ignore AbortSignal pre-dispatch abort inside CryptolensWorkerClient",
        'if (signal?.aborted) {\n      throw new Error("CANCELLED: aborted before queue dispatch");\n    }',
        "if (false && signal?.aborted) {}",
        ("node", "scripts/run_ts_security_tests.mjs"),
    ),
    MutantSpec(
        "M08-MUT-11",
        "conceal_missing_evidence",
        "python",
        "src/cryptolens_ref/runtime/scheduler.py",
        "Set implies_authenticity=True for scheduled/skipped stages",
        '"implies_authenticity": False,',
        '"implies_authenticity": True,',
        (str(PYTHON), "-m", "pytest", "tests/test_m08_runtime_and_scheduler.py", "-q"),
    ),
    MutantSpec(
        "M08-MUT-12",
        "conceal_missing_evidence",
        "rust",
        "crates/cryptolens-policy/src/scheduler.rs",
        "Omit missing evidence reason when FAST profile skips watermark stage",
        '        incomplete.insert(\n            "watermark_recovery".into(),\n            "Skipped by FAST profile (non-authenticity)".into(),\n        );',
        "        // mutated: concealed missing evidence",
        ("cargo", "test", "-p", "cryptolens-policy", "--quiet"),
    ),
    MutantSpec(
        "M08-MUT-13",
        "weaken_privacy",
        "rust",
        "crates/cryptolens-provenance/src/c2pa_adapter.rs",
        "Allow online_authorized C2PA network options under offline_strict policy",
        "    if policy.mode == ExecutionMode::OfflineStrict\n        && options.mode == ExecutionMode::OnlineAuthorized",
        "    if false\n        && policy.mode == ExecutionMode::OfflineStrict\n        && options.mode == ExecutionMode::OnlineAuthorized",
        ("cargo", "test", "-p", "cryptolens-provenance", "--quiet"),
    ),
    MutantSpec(
        "M08-MUT-14",
        "weaken_privacy",
        "python",
        "src/cryptolens_ref/policy.py",
        "Allow arbitrary online network policy mode inside PolicyConfig",
        'if self.mode not in ("offline_strict", "cached_trust_bundle"):',
        'if False and self.mode not in ("offline_strict", "cached_trust_bundle"):',
        (str(PYTHON), "-m", "pytest", "tests/test_evidence_and_policy.py", "-q"),
    ),
)


def _run_python_mutant(m: MutantSpec, target_file: Path) -> str:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        shutil.copytree(ROOT / "src", tmp / "src")
        shutil.copytree(ROOT / "tests", tmp / "tests")
        shutil.copytree(ROOT / "schemas", tmp / "schemas")
        rel_target = tmp / m.rel_file
        txt = rel_target.read_text(encoding="utf-8")
        if m.old_code not in txt:
            return "INVALID"
        rel_target.write_text(txt.replace(m.old_code, m.new_code, 1), encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(tmp / "src")
        res = subprocess.run(m.command, cwd=str(tmp), env=env, capture_output=True, text=True, timeout=120)
        return "KILLED" if res.returncode != 0 else "SURVIVED"


def _run_ts_mutant(m: MutantSpec, target_file: Path) -> str:
    orig = target_file.read_text(encoding="utf-8")
    if m.old_code not in orig:
        return "INVALID"
    try:
        target_file.write_text(orig.replace(m.old_code, m.new_code, 1), encoding="utf-8")
        web_dir = ROOT / "web"
        b_res = subprocess.run(["npm.cmd" if sys.platform == "win32" else "npm", "run", "build"], cwd=str(web_dir), capture_output=True, text=True, timeout=60)
        if b_res.returncode != 0:
            return "KILLED"
        t_res = subprocess.run(m.command, cwd=str(web_dir), capture_output=True, text=True, timeout=60)
        return "KILLED" if t_res.returncode != 0 else "SURVIVED"
    finally:
        target_file.write_text(orig, encoding="utf-8")
        subprocess.run(["npm.cmd" if sys.platform == "win32" else "npm", "run", "build"], cwd=str(ROOT / "web"), capture_output=True, text=True, timeout=60)


def _run_rust_mutant(m: MutantSpec, target_file: Path) -> str:
    orig = target_file.read_text(encoding="utf-8")
    if m.old_code not in orig:
        return "INVALID"
    try:
        target_file.write_text(orig.replace(m.old_code, m.new_code, 1), encoding="utf-8")
        res = subprocess.run(m.command, cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        return "KILLED" if res.returncode != 0 else "SURVIVED"
    finally:
        target_file.write_text(orig, encoding="utf-8")


def main() -> int:
    results = []
    executed = 0
    killed = 0
    survived = 0
    invalid = 0

    for m in MUTANTS:
        target = ROOT / m.rel_file
        if m.ecosystem == "python":
            status = _run_python_mutant(m, target)
        elif m.ecosystem == "typescript":
            status = _run_ts_mutant(m, target)
        else:
            status = _run_rust_mutant(m, target)

        if status == "INVALID":
            invalid += 1
        else:
            executed += 1
            if status == "KILLED":
                killed += 1
            else:
                survived += 1
        print(f"[{m.mutant_id}] ({m.ecosystem}/{m.category}) -> {status}")
        results.append(
            {
                "mutant_id": m.mutant_id,
                "category": m.category,
                "ecosystem": m.ecosystem,
                "file": m.rel_file,
                "description": m.description,
                "status": status,
            }
        )

    summary = {
        "schema_version": "cryptolens.m08_mutation_campaign.v1",
        "total_defined": len(MUTANTS),
        "executed": executed,
        "killed": killed,
        "survived": survived,
        "invalid": invalid,
        "kill_rate_over_executed": round(killed / executed, 4) if executed > 0 else 0.0,
        "results": results,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Summary: executed={executed}, killed={killed}, survived={survived}, invalid={invalid}")
    return 0 if survived == 0 and invalid == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
