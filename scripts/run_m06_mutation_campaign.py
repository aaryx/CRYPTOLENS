"""M06-T16 Targeted Security Mutation Testing Campaign for CRYPTOLENS NEXUS Fusion v2.

Runs 32 isolated in-copy security & formal-logic mutations over `dependency_graph.py`
and `fusion_v2.py` using a temporary copy of `src/cryptolens_ref` on PYTHONPATH.
Live source files are never modified.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
OUT_JSON = ROOT / "reports" / "mission-06" / "nexus-mutation-results.json"


@dataclass(frozen=True)
class MutantSpec:
    mutant_id: str
    rel_file: str
    description: str
    severity: str
    old_code: str
    new_code: str
    test_targets: tuple[str, ...]


MUTANTS: tuple[MutantSpec, ...] = (
    # --- Dependency Graph Security & Resource Bounds (dependency_graph.py) ---
    MutantSpec(
        "M06-PY-01",
        "cryptolens_ref/dependency_graph.py",
        "Bypass MAX_GRAPH_NODES bound check",
        "CRITICAL",
        "if len(ordered) > MAX_GRAPH_NODES:",
        "if False and len(ordered) > MAX_GRAPH_NODES:",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-02",
        "cryptolens_ref/dependency_graph.py",
        "Bypass MAX_GRAPH_EDGES bound check",
        "CRITICAL",
        "if edge_count > MAX_GRAPH_EDGES:",
        "if False and edge_count > MAX_GRAPH_EDGES:",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-03",
        "cryptolens_ref/dependency_graph.py",
        "Suppress self-loop dependency rejection",
        "HIGH",
        "if not isinstance(dep, str) or not dep.strip() or dep == rec.evidence_id:",
        "if not isinstance(dep, str) or not dep.strip():",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-04",
        "cryptolens_ref/dependency_graph.py",
        "Suppress missing dependency ID recording",
        "HIGH",
        "missing_ids.add(dep)",
        "pass",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-05",
        "cryptolens_ref/dependency_graph.py",
        "Suppress non-list dependency_ids validation error",
        "MEDIUM",
        'invalid_ids.add(f"{rec.evidence_id}:non_list_dependency_ids")',
        "pass",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-06",
        "cryptolens_ref/dependency_graph.py",
        "Suppress cycle_detected flag on back-edge discovery",
        "CRITICAL",
        "cycle_detected = True",
        "cycle_detected = cycle_detected",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-07",
        "cryptolens_ref/dependency_graph.py",
        "Bypass shared_manifest_id corroboration collapse",
        "HIGH",
        "if isinstance(smid, str) and smid.strip():",
        "if False and isinstance(smid, str) and smid.strip():",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-08",
        "cryptolens_ref/dependency_graph.py",
        "Bypass shared_anchor_id corroboration collapse",
        "HIGH",
        "if isinstance(said, str) and said.strip():",
        "if False and isinstance(said, str) and said.strip():",
        ("tests/test_m06_fusion_tdd.py",),
    ),
    MutantSpec(
        "M06-PY-09",
        "cryptolens_ref/dependency_graph.py",
        "Bypass DAG parent-ancestor independence grouping",
        "HIGH",
        "elif root != eid:\n            ind_group[eid] = f\"dag:{root}\"",
        "elif False and root != eid:\n            ind_group[eid] = f\"dag:{root}\"",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-10",
        "cryptolens_ref/dependency_graph.py",
        "Bypass model_family grouping for correlated passive branches",
        "MEDIUM",
        "elif rec.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION and isinstance(rec.attributes.get(\"model_family\"), str):",
        "elif False and rec.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION:",
        ("tests/test_m06_fusion_tdd.py",),
    ),
    MutantSpec(
        "M06-PY-11",
        "cryptolens_ref/dependency_graph.py",
        "Drop first-member exclusion slice in collapsed_duplicate_evidence",
        "MEDIUM",
        "collapsed.extend(smembers[1:])",
        "collapsed.extend(smembers)",
        ("tests/test_m06_fusion_tdd.py",),
    ),
    # --- Belnap Paraconsistent Reasoning & Epistemic Isolation (fusion_v2.py) ---
    MutantSpec(
        "M06-PY-12",
        "cryptolens_ref/fusion_v2.py",
        "Misclassify CF-01/CF-05/CF-07 formal contradictions as non-contradictory",
        "CRITICAL",
        'if rule_code.startswith(("CF-01_", "CF-05_", "CF-07_")):\n        return "FORMAL_CONTRADICTION", True',
        'if rule_code.startswith(("CF-01_", "CF-05_", "CF-07_")):\n        return "FORMAL_CONTRADICTION", False',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-13",
        "cryptolens_ref/fusion_v2.py",
        "Escalate benign CF-03/CF-08 scope differences into logical contradictions",
        "HIGH",
        'if rule_code.startswith(("CF-03_", "CF-08_")):\n        return "SCOPE_DIFFERENCE_NON_CONTRADICTORY", False',
        'if rule_code.startswith(("CF-03_", "CF-08_")):\n        return "FORMAL_CONTRADICTION", True',
        ("tests/test_m06_fusion_tdd.py",),
    ),
    MutantSpec(
        "M06-PY-14",
        "cryptolens_ref/fusion_v2.py",
        "Conflate BELNAP BOTH_SUPPORTED_AND_OPPOSED into SUPPORTED_ONLY",
        "CRITICAL",
        "if sup_groups and opp_groups:\n            bstate = BelnapState.BOTH_SUPPORTED_AND_OPPOSED",
        "if False and sup_groups and opp_groups:\n            bstate = BelnapState.BOTH_SUPPORTED_AND_OPPOSED",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-15",
        "cryptolens_ref/fusion_v2.py",
        "Break independent support deduplication (use rec.evidence_id always)",
        "HIGH",
        'gid = dg.independence_group_by_id.get(rec.evidence_id, f"singleton:{rec.evidence_id}")',
        'gid = f"singleton:{rec.evidence_id}"',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-16",
        "cryptolens_ref/fusion_v2.py",
        "Drop AI watermark opposition against DECLARED_ORIGIN_HUMAN_CAPTURE",
        "CRITICAL",
        'out.append((Predicate.DECLARED_ORIGIN_HUMAN_CAPTURE, "CREATION_TIME", tier, "OPPOSES"))',
        "pass",
        ("tests/test_m06_fusion_tdd.py",),
    ),
    MutantSpec(
        "M06-PY-17",
        "cryptolens_ref/fusion_v2.py",
        "Enforce false equivalence by mapping UNAVAILABLE watermark to OPPOSES",
        "HIGH",
        '        else:\n            v = "UNAVAILABLE"\n        out.append((Predicate.WATERMARK_LOCATOR_RECOVERED',
        '        else:\n            v = "OPPOSES"\n        out.append((Predicate.WATERMARK_LOCATOR_RECOVERED',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-18",
        "cryptolens_ref/fusion_v2.py",
        "Ignore watermark_max_fpr threshold gate in Belnap vote",
        "HIGH",
        "fpr_ok = rec.calibration.empirical_fpr <= policy.watermark_max_fpr",
        "fpr_ok = True",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-19",
        "cryptolens_ref/fusion_v2.py",
        "Treat uncalibrated passive score as valid SUPPORTS vote instead of ABSTAINED",
        "HIGH",
        'if vs == VerificationStatus.INDETERMINATE or (rec.calibration is not None and not rec.calibration.calibrated):\n            pv = "ABSTAINED"',
        'if False and vs == VerificationStatus.INDETERMINATE:\n            pv = "ABSTAINED"',
        ("tests/test_m06_fusion_tdd.py",),
    ),
    MutantSpec(
        "M06-PY-20",
        "cryptolens_ref/fusion_v2.py",
        "Drop revoked signer from established violations list",
        "CRITICAL",
        'if axes["signer_trust"] == "REVOKED_SIGNER":\n        violations.append("REVOKED_SIGNER")',
        'if False and axes["signer_trust"] == "REVOKED_SIGNER":\n        violations.append("REVOKED_SIGNER")',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-21",
        "cryptolens_ref/fusion_v2.py",
        "Drop spatial proof failure from established violations list",
        "CRITICAL",
        'if axes["spatial_proof"] in ("SPATIAL_VIOLATION_LOCALIZED", "ROOT_ONLY_BROKEN_UNLOCALIZABLE"):\n        violations.append(axes["spatial_proof"])',
        'if False and axes["spatial_proof"] in ("SPATIAL_VIOLATION_LOCALIZED", "ROOT_ONLY_BROKEN_UNLOCALIZABLE"):\n        violations.append(axes["spatial_proof"])',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-22",
        "cryptolens_ref/fusion_v2.py",
        "Drop formal contradiction discrepancy from violations list",
        "CRITICAL",
        'if any(d["is_logical_contradiction"] for d in discrepancies):\n        violations.extend(sorted(d["rule_code"] for d in discrepancies if d["is_logical_contradiction"]))',
        "pass",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-23",
        "cryptolens_ref/fusion_v2.py",
        "CRITICAL INVARIANT BREACH: allow abstention to override established violations",
        "CRITICAL",
        "if violations:",
        "if False and violations:",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-24",
        "cryptolens_ref/fusion_v2.py",
        "Fail-open: emit VERIFIED_PROVENANCE for untrusted signer when crypto math passes",
        "CRITICAL",
        'elif axes["signer_trust"] in ("UNTRUSTED_SIGNER", "EXPIRED_WITHOUT_TSA") or "UNTRUSTED_SIGNER" in v1["summary_labels"]:',
        'elif False and axes["signer_trust"] in ("UNTRUSTED_SIGNER", "EXPIRED_WITHOUT_TSA"):',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-25",
        "cryptolens_ref/fusion_v2.py",
        "Suppress ABSTAIN decision when cycle/OOD abstention reason exists",
        "HIGH",
        'elif abst_reasons or v1["abstention"]["abstained"]:\n        abst_triggered = True',
        "elif False:\n        abst_triggered = True",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-26",
        "cryptolens_ref/fusion_v2.py",
        "Fail-open passive anomaly escalation by downgrading MANIPULATION_SUSPECTED to LOW_ANOMALY_NO_PROVENANCE",
        "HIGH",
        '    elif axes["forensic_suspicion"] == "ELEVATED_ANOMALY_CALIBRATED":\n        abst_triggered = False\n        decision = "MANIPULATION_SUSPECTED"',
        '    elif axes["forensic_suspicion"] == "ELEVATED_ANOMALY_CALIBRATED":\n        abst_triggered = False\n        decision = "LOW_ANOMALY_NO_PROVENANCE"',
        ("tests/test_m06_security_fuzz_audit.py",),
    ),
    MutantSpec(
        "M06-PY-27",
        "cryptolens_ref/fusion_v2.py",
        "Suppress TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH discrepancy emission",
        "HIGH",
        'if axes["provenance_status"] == "VERIFIED_BINDING" and axes["signer_trust"] in ("UNTRUSTED_SIGNER", "REVOKED_SIGNER", "EXPIRED_WITHOUT_TSA"):',
        'if False and axes["provenance_status"] == "VERIFIED_BINDING":',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-28",
        "cryptolens_ref/fusion_v2.py",
        "Suppress OP-01_CYCLIC_OR_MISSING_DEPENDENCY discrepancy emission",
        "HIGH",
        '    if dg.cycle_detected or dg.missing_dependency_ids or dg.invalid_dependency_ids:\n        discrepancies.append(',
        '    if False and (dg.cycle_detected or dg.missing_dependency_ids or dg.invalid_dependency_ids):\n        discrepancies.append(',
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-29",
        "cryptolens_ref/fusion_v2.py",
        "Break ambiguous watermark identifier abstention check",
        "HIGH",
        'and r.attributes.get("watermark_state") == "IDENTIFIER_AMBIGUOUS"',
        "and False",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_security_fuzz_audit.py"),
    ),
    MutantSpec(
        "M06-PY-30",
        "cryptolens_ref/fusion_v2.py",
        "Suppress CROSS_SIGNAL_DISCREPANCY escalation to CONFLICTING_EVIDENCE",
        "HIGH",
        '    elif any(d["discrepancy_class"] in ("FORMAL_CONTRADICTION", "CROSS_SIGNAL_DISCREPANCY") for d in discrepancies):\n        abst_triggered = False\n        decision = "CONFLICTING_EVIDENCE"',
        '    elif False:\n        abst_triggered = False\n        decision = "CONFLICTING_EVIDENCE"',
        ("tests/test_m06_fusion_tdd.py",),
    ),
    MutantSpec(
        "M06-PY-31",
        "cryptolens_ref/fusion_v2.py",
        "Suppress DEPENDENCY_GRAPH_ANOMALY abstention reason",
        "HIGH",
        '    if dg.cycle_detected or dg.missing_dependency_ids or dg.invalid_dependency_ids:\n        abst_reasons.append("DEPENDENCY_GRAPH_ANOMALY")',
        "    if False:\n        pass",
        ("tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py"),
    ),
    MutantSpec(
        "M06-PY-32",
        "cryptolens_ref/fusion_v2.py",
        "Drop PASSIVE_ABSTAINED_OR_UNRELIABLE when passive model is INDETERMINATE",
        "HIGH",
        'if passive_abstained and axes["provenance_status"] in ("NO_PROVENANCE", "UNAVAILABLE") and axes["spatial_proof"] == "NOT_AVAILABLE":',
        "if False:",
        ("tests/test_m06_fusion_tdd.py",),
    ),
)


def main() -> int:
    results = []
    killed = 0
    survived = 0
    with tempfile.TemporaryDirectory(prefix="cryptolens_m06_mut_") as tmp:
        tmp_src = Path(tmp) / "src"
        shutil.copytree(ROOT / "src", tmp_src)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(tmp_src)

        baseline = subprocess.run(
            [str(PYTHON), "-m", "pytest", "-o", f"pythonpath={tmp_src}", "-q", "tests/test_m06_fusion_tdd.py", "tests/test_m06_formal_invariants.py", "tests/test_m06_security_fuzz_audit.py"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        if baseline.returncode != 0:
            print("Baseline mutation test suite failed:", baseline.stdout, baseline.stderr)
            return 1

        for m in MUTANTS:
            target = tmp_src / m.rel_file
            orig_text = target.read_text(encoding="utf-8")
            assert m.old_code in orig_text, f"{m.mutant_id}: target snippet not found in {m.rel_file}"
            assert orig_text.count(m.old_code) == 1, f"{m.mutant_id}: target snippet non-unique in {m.rel_file}"
            mutated_text = orig_text.replace(m.old_code, m.new_code, 1)
            try:
                target.write_text(mutated_text, encoding="utf-8")
                pycache = target.parent / "__pycache__"
                if pycache.exists():
                    shutil.rmtree(pycache, ignore_errors=True)
                proc = subprocess.run(
                    [
                        str(PYTHON),
                        "-m",
                        "pytest",
                        "-o",
                        f"pythonpath={tmp_src}",
                        "-x",
                        "-q",
                        "tests/test_m06_fusion_tdd.py",
                        "tests/test_m06_formal_invariants.py",
                        "tests/test_m06_security_fuzz_audit.py",
                    ],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                status = "KILLED" if proc.returncode != 0 else "SURVIVED"
            finally:
                target.write_text(orig_text, encoding="utf-8")
                pycache = target.parent / "__pycache__"
                if pycache.exists():
                    shutil.rmtree(pycache, ignore_errors=True)

            if status == "KILLED":
                killed += 1
            else:
                survived += 1
            print(f"[{status:8s}] {m.mutant_id} ({m.severity}): {m.description}", flush=True)
            results.append(
                {
                    "mutant_id": m.mutant_id,
                    "file": m.rel_file,
                    "severity": m.severity,
                    "description": m.description,
                    "status": status,
                    "test_targets": list(m.test_targets),
                }
            )

    summary = {
        "schema_version": "cryptolens.mutation_campaign.v1",
        "mission": "M06",
        "total_mutants": len(MUTANTS),
        "killed": killed,
        "survived": survived,
        "kill_rate": round(killed / float(len(MUTANTS)), 4),
        "mutants": results,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Mutation summary: {killed}/{len(MUTANTS)} killed ({summary['kill_rate'] * 100:.1f}%) -> {OUT_JSON.relative_to(ROOT)}")
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
