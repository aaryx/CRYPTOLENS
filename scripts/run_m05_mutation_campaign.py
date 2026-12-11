"""M05-T17 Targeted Security Mutation Testing Campaign for CRYPTOLENS SPECTRA.

Runs isolated in-copy mutations (>= 32 targeted mutants) using a temporary copy of `src/cryptolens_ref`
on PYTHONPATH so live source files are never dirtied.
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
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
OUT_JSON = ROOT / "reports" / "mission-05" / "forensics-mutation-results.json"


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
    # --- Group A: Preprocessing & Coordinate Alignment (M05-T07) ---
    MutantSpec(
        "M05-PY-01",
        "cryptolens_ref/forensics/preprocessing.py",
        "Bypass max_encoded_bytes upper bound check",
        "HIGH",
        "if len(raw_bytes) > cfg.max_encoded_bytes:",
        "if False and len(raw_bytes) > cfg.max_encoded_bytes:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-02",
        "cryptolens_ref/forensics/preprocessing.py",
        "Bypass max_pixels decompression bomb check",
        "CRITICAL",
        "if total_pixels > cfg.max_pixels:",
        "if False and total_pixels > cfg.max_pixels:",
        ("tests/test_forensic_preprocessing_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-03",
        "cryptolens_ref/forensics/preprocessing.py",
        "Bypass max_width/max_height dimension cap",
        "HIGH",
        "if w > cfg.max_width or h > cfg.max_height:",
        "if False and (w > cfg.max_width or h > cfg.max_height):",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-04",
        "cryptolens_ref/forensics/preprocessing.py",
        "Accept animated multiframe GIF silently",
        "MEDIUM",
        "if n_frames > 1:",
        "if False and n_frames > 1:",
        ("tests/test_forensic_preprocessing_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-05",
        "cryptolens_ref/forensics/preprocessing.py",
        "Break EXIF orientation 6 inverse rotation (k=1 -> k=3)",
        "HIGH",
        "    if orientation == 6:\n        # 90 CW = 270 CCW = rot90(..., k=3)\n        return np.rot90(arr, 3).copy()",
        "    if orientation == 6:\n        return np.rot90(arr, 1).copy()",
        ("tests/test_forensic_preprocessing_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-06",
        "cryptolens_ref/forensics/preprocessing.py",
        "Break EXIF orientation 8 inverse mapping",
        "HIGH",
        "    if exif_orientation == 8:\n        return np.rot90(oriented_map, 3).copy()",
        "    if exif_orientation == 8:\n        return np.rot90(oriented_map, 1).copy()",
        ("tests/test_forensic_preprocessing_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-07",
        "cryptolens_ref/forensics/preprocessing.py",
        "Fail to crop padded border in map_output_to_oriented",
        "HIGH",
        "    cropped_native = raw_output[:out_vh, :out_vw]",
        "    cropped_native = raw_output",
        ("tests/test_forensic_preprocessing_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-08",
        "cryptolens_ref/forensics/preprocessing.py",
        "Omit had_alpha flag on RGBA media",
        "MEDIUM",
        "                had_alpha = raw_mode in (\"RGBA\", \"LA\", \"PA\") or (raw_mode == \"P\" and \"transparency\" in img.info)",
        "                had_alpha = False",
        ("tests/test_forensic_preprocessing_tdd.py",),
    ),
    # --- Group B: Offline Model Lock, License & Runtime Security (M05-T03/T06/T15) ---
    MutantSpec(
        "M05-PY-09",
        "cryptolens_ref/forensics/backend.py",
        "Allow RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE models without opt-in",
        "CRITICAL",
        "if tier == \"RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE\" and not self.allow_research_models:",
        "if False:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-10",
        "cryptolens_ref/forensics/backend.py",
        "Disable relative_to project root containment check (CWE-22)",
        "CRITICAL",
        "        try:\n            resolved.relative_to(self.project_root)\n        except ValueError as exc:\n            raise OfflineModelLockError(\"MODEL_PATH_TRAVERSAL\", f\"Model path escapes project root: {rel!r}\") from exc",
        "        pass",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-11",
        "cryptolens_ref/forensics/backend.py",
        "Allow absolute local_path in model-lock.json",
        "CRITICAL",
        "if not rel or Path(rel).is_absolute():",
        "if not rel:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-12",
        "cryptolens_ref/forensics/backend.py",
        "Skip external_data sidecar check when external_data_used == False",
        "HIGH",
        "if entry.get(\"external_data_used\") is False:",
        "if False:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-13",
        "cryptolens_ref/forensics/backend.py",
        "Skip ONNX artifact size_bytes verification",
        "HIGH",
        "if expected_size is not None and actual_size != int(expected_size):",
        "if False:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-14",
        "cryptolens_ref/forensics/backend.py",
        "Skip ONNX artifact SHA-256 verification",
        "CRITICAL",
        "if actual_sha != expected_sha:",
        "if False:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-15",
        "cryptolens_ref/forensics/backend.py",
        "Suppress NaN/Inf non-finite tensor check",
        "CRITICAL",
        "    if not np.all(np.isfinite(arr)):",
        "    if False:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-16",
        "cryptolens_ref/forensics/backend.py",
        "Allow image < 32 px into TruFor inference",
        "MEDIUM",
        "        h_o, w_o = canon.oriented_shape\n        if min(h_o, w_o) < 32:\n            raise ForensicInferenceError(\n                \"IMAGE_TOO_SMALL\",\n                f\"TruFor requires oriented dimensions >= 32x32, got {h_o}x{w_o}\",",
        "        h_o, w_o = canon.oriented_shape\n        if False:\n            raise ForensicInferenceError(\n                \"IMAGE_TOO_SMALL\",\n                f\"TruFor requires oriented dimensions >= 32x32, got {h_o}x{w_o}\",",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-17",
        "cryptolens_ref/forensics/backend.py",
        "Accept wrong localization_logits batch dimension",
        "HIGH",
        "if loc_logits.ndim != 4 or loc_logits.shape[0] != 1 or loc_logits.shape[1] != 2:",
        "if loc_logits.ndim != 4 or loc_logits.shape[1] != 2:",
        ("tests/test_forensic_runtime_security.py",),
    ),
    # --- Group C: Reliability, Unknown/Failed States, Epistemic Separation (M05-T08/T09) ---
    MutantSpec(
        "M05-PY-18",
        "cryptolens_ref/forensics/reliability.py",
        "Classify low-reliability pixels as valid baseline",
        "HIGH",
        "    low_rel_mask = rel_map < np.float32(min_pixel_reliability)",
        "    low_rel_mask = np.zeros_like(rel_map, dtype=bool)",
        ("tests/test_forensic_localization_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-19",
        "cryptolens_ref/forensics/reliability.py",
        "Allow anomaly flags inside low-reliability regions",
        "HIGH",
        "    anom_mask = valid_mask & (anomaly_map >= np.float32(pixel_threshold))",
        "    anom_mask = (anomaly_map >= np.float32(pixel_threshold))",
        ("tests/test_forensic_localization_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-20",
        "cryptolens_ref/forensics/localization.py",
        "Disable abstain trigger on small images / low reliability",
        "HIGH",
        "    if rel_eval.should_abstain:",
        "    if False:",
        ("tests/test_forensic_localization_tdd.py", "tests/test_forensic_runtime_security.py", "tests/test_m05_comprehensive_suite.py"),
    ),
    MutantSpec(
        "M05-PY-21",
        "cryptolens_ref/forensics/localization.py",
        "Return PASSIVE_WITHIN_BASELINE instead of failed coverage on ANALYSIS_FAILED",
        "CRITICAL",
        "    state_map = np.full(oriented_shape, STATE_ANALYSIS_UNAVAILABLE, dtype=np.uint8)",
        "    state_map = np.full(oriented_shape, STATE_PASSIVE_WITHIN_BASELINE, dtype=np.uint8)",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-22",
        "cryptolens_ref/forensics/localization.py",
        "Paint ANALYSIS_UNAVAILABLE pure bright green (0,255,0)",
        "HIGH",
        "        STATE_ANALYSIS_UNAVAILABLE: np.array([75.0, 85.0, 99.0], dtype=np.float32),        # dark gray",
        "        STATE_ANALYSIS_UNAVAILABLE: np.array([0.0, 255.0, 0.0], dtype=np.float32),",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-23",
        "cryptolens_ref/forensics/reporting.py",
        "Downgrade ANALYSIS_FAILED verification_status to VALID in EvidenceRecord",
        "CRITICAL",
        "    if result.status == \"ANALYSIS_FAILED\":\n        vstat = VerificationStatus.FAILED",
        "    if result.status == \"ANALYSIS_FAILED\":\n        vstat = VerificationStatus.VALID",
        ("tests/test_forensic_runtime_security.py",),
    ),
    MutantSpec(
        "M05-PY-24",
        "cryptolens_ref/forensics/reporting.py",
        "Emit false TrustStatus.TRUSTED_VERIFIED from passive forensic report",
        "CRITICAL",
        "        trust_status=TrustStatus.NOT_APPLICABLE,",
        "        trust_status=TrustStatus.TRUSTED_VERIFIED,",
        ("tests/test_forensic_localization_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-25",
        "cryptolens_ref/forensics/reporting.py",
        "Set evidence_class to CRYPTOGRAPHIC_FACT on passive output",
        "CRITICAL",
        "        evidence_class=EvidenceClass.PASSIVE_FORENSIC_PREDICTION,",
        "        evidence_class=EvidenceClass.CRYPTOGRAPHIC_FACT,",
        ("tests/test_forensic_localization_tdd.py",),
    ),
    # --- Group D: Calibration Split Hygiene (M05-T10) ---
    MutantSpec(
        "M05-PY-26",
        "cryptolens_ref/forensics/calibration.py",
        "Remove pilot_eval split leakage guard during fit",
        "CRITICAL",
        "    if any(s != \"calibration\" for s in split_names):",
        "    if False:",
        ("tests/test_forensic_calibration_tdd.py",),
    ),
    MutantSpec(
        "M05-PY-27",
        "cryptolens_ref/forensics/calibration.py",
        "Break AUROC win counting on ties",
        "MEDIUM",
        "        wins += float(np.sum(vp > neg)) + 0.5 * float(np.sum(vp == neg))",
        "        wins += float(np.sum(vp > neg))",
        ("tests/test_forensic_calibration_tdd.py",),
    ),
    # --- Group E: Four-Signal Reconciliation & Registry Integrity (M05-T01/T14) ---
    MutantSpec(
        "M05-PY-28",
        "cryptolens_ref/reconciliation.py",
        "Drop CF-08 spatial intact vs elevated passive tension detection",
        "HIGH",
        "    if spatial_proof == \"ALL_TILES_INTACT\" and forensic_suspicion == \"ELEVATED_ANOMALY_CALIBRATED\":",
        "    if False:",
        ("tests/differential/test_four_signal_policy_parity.py",),
    ),
    MutantSpec(
        "M05-PY-29",
        "cryptolens_ref/reconciliation.py",
        "Drop CF-09 watermark binding mismatch vs clean passive conflict",
        "HIGH",
        "    if wm_mismatch_ids and clean_passive_ids:",
        "    if False:",
        ("tests/differential/test_four_signal_policy_parity.py",),
    ),
    MutantSpec(
        "M05-PY-30",
        "cryptolens_ref/reconciliation.py",
        "Ignore localized PASSIVE_ANOMALY_OBSERVED when scalar score below threshold",
        "HIGH",
        "        loc_elevated = r.attributes.get(\"localization_status\") == \"PASSIVE_ANOMALY_OBSERVED\"",
        "        loc_elevated = False",
        ("tests/differential/test_four_signal_policy_parity.py",),
    ),
    MutantSpec(
        "M05-PY-31",
        "cryptolens_ref/reconciliation.py",
        "Swap precedence so ABSTAIN overrides SPATIAL_INTEGRITY_VIOLATION",
        "CRITICAL",
        "        \"SPATIAL_INTEGRITY_VIOLATION\",\n        \"CONFLICTING_EVIDENCE\",\n        \"UNTRUSTED_SIGNER\",\n        \"ABSTAIN\",",
        "        \"ABSTAIN\",\n        \"SPATIAL_INTEGRITY_VIOLATION\",\n        \"CONFLICTING_EVIDENCE\",\n        \"UNTRUSTED_SIGNER\",",
        ("tests/differential/test_four_signal_policy_parity.py",),
    ),
    MutantSpec(
        "M05-PY-32",
        "cryptolens_ref/watermark/registry.py",
        "Bypass signed c2pa.soft-binding requirement on recovered registry manifest",
        "CRITICAL",
        "        if require_signed_soft_binding and not bound_match:",
        "        if False and not bound_match:",
        ("tests/test_m05_t01_remediation.py",),
    ),
)


def main() -> int:
    results = []
    killed = 0
    survived = 0

    with tempfile.TemporaryDirectory() as td:
        tmp_src = Path(td) / "src"
        shutil.copytree(ROOT / "src", tmp_src)

        env = os.environ.copy()
        env["PYTHONPATH"] = str(tmp_src)

        # Override pyproject.toml pythonpath=["src"] so tmp_src strictly takes precedence!
        base = subprocess.run(
            [str(PYTHON), "-m", "pytest", "-o", f"pythonpath={tmp_src}", "-q", "tests/test_forensic_runtime_security.py"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if base.returncode != 0:
            print("Baseline copy check failed!", base.stdout, base.stderr)
            return 1

        for m in MUTANTS:
            target = tmp_src / m.rel_file
            orig_text = target.read_text(encoding="utf-8")
            assert m.old_code in orig_text, f"{m.mutant_id}: target snippet not found in {m.rel_file}"
            assert orig_text.count(m.old_code) == 1, f"{m.mutant_id}: target snippet non-unique in {m.rel_file}"

            mutated_text = orig_text.replace(m.old_code, m.new_code, 1)
            try:
                target.write_text(mutated_text, encoding="utf-8")
                # Remove cached bytecode so Python always loads fresh mutated source
                pycache = target.parent / "__pycache__"
                if pycache.exists():
                    shutil.rmtree(pycache, ignore_errors=True)
                proc = subprocess.run(
                    [str(PYTHON), "-m", "pytest", "-o", f"pythonpath={tmp_src}", "-x", "-q", *m.test_targets],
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
            print(f"[{status:8s}] {m.mutant_id} ({m.severity}): {m.description}")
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
