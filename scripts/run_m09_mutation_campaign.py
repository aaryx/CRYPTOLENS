"""M09-T29: Targeted Mission 09 security & semantic invariant mutation testing campaign.

Applies single isolated source mutations (Rust BMFF, temporal Merkle, C2PA video binding;
Python bounded decoder, sampling gap semantics, video reconciliation invariants;
TypeScript browser worker MP4 routing) and verifies every mutant is killed with
deterministic source restoration inside `finally`.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = ROOT / "reports" / "mission-09" / "video-mutation-results.json"


@dataclass
class MutantSpec:
    mutant_id: str
    layer: str
    file_rel: str
    target: str
    replacement: str
    gate_cmd: list[str]
    needs_npm_build: bool = False
    is_node_json_check: bool = False


MUTANTS: list[MutantSpec] = [
    MutantSpec(
        mutant_id="M09-MUT-01",
        layer="rust_bmff",
        file_rel="crates/cryptolens-video/src/bmff.rs",
        target="b\"sinf\" => {\n                if let Some(tr) = st.current_track.as_mut() {\n                    tr.has_sinf = true;\n                    tr.codec = VideoCodecSupport::EncryptedTrack;",
        replacement="b\"sinf\" => {\n                if let Some(tr) = st.current_track.as_mut() {\n                    tr.has_sinf = false;\n                    tr.codec = VideoCodecSupport::H264Avc;",
        gate_cmd=["cargo", "test", "-p", "cryptolens-video", "--test", "video_bmff_and_temporal_tests"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-02",
        layer="rust_bmff",
        file_rel="crates/cryptolens-video/src/bmff.rs",
        target="if st.is_fragmented_moof && !bounds.allow_fragmented_mp4 {",
        replacement="if false && st.is_fragmented_moof && !bounds.allow_fragmented_mp4 {",
        gate_cmd=["cargo", "test", "-p", "cryptolens-video", "--test", "video_bmff_and_temporal_tests"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-03",
        layer="rust_bmff",
        file_rel="crates/cryptolens-video/src/bmff.rs",
        target="if w == 0",
        replacement="if false && w == 0",
        gate_cmd=["cargo", "test", "-p", "cryptolens-video", "--test", "video_bmff_and_temporal_tests"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-04",
        layer="rust_temporal",
        file_rel="crates/cryptolens-video/src/temporal_commit.rs",
        target="h.update(f.pts_us.to_be_bytes());",
        replacement="h.update(0u64.to_be_bytes());",
        gate_cmd=["cargo", "test", "-p", "cryptolens-video", "--test", "video_bmff_and_temporal_tests"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-05",
        layer="rust_c2pa",
        file_rel="crates/cryptolens-provenance/src/video_c2pa.rs",
        target="bmff_hard_binding_valid: bmff_match && !bmff_mismatch,",
        replacement="bmff_hard_binding_valid: true,",
        gate_cmd=["cargo", "test", "-p", "cryptolens-provenance", "--test", "video_c2pa_tests"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-06",
        layer="python_decoder",
        file_rel="src/cryptolens_ref/video/decoder.py",
        target='FORBIDDEN_URI_PREFIXES = ("http:/", "https:/", "rtmp:/", "rtsp:/", "udp:/", "tcp:/", "file:/", "concat:", "subfile:", "pipe:")',
        replacement='FORBIDDEN_URI_PREFIXES = ()',
        gate_cmd=[str(ROOT / ".venv" / "Scripts" / "python.exe"), "-m", "pytest", "tests/test_m09_decoder_sampling_forensics.py", "-q"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-07",
        layer="python_decoder",
        file_rel="src/cryptolens_ref/video/decoder.py",
        target="if cancel_check is not None and cancel_check():",
        replacement="if False and cancel_check is not None and cancel_check():",
        gate_cmd=[str(ROOT / ".venv" / "Scripts" / "python.exe"), "-m", "pytest", "tests/test_m09_decoder_sampling_forensics.py", "-q"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-08",
        layer="python_sampling",
        file_rel="src/cryptolens_ref/video/sampling.py",
        target='status: str = "UNKNOWN_UNSAMPLED"',
        replacement='status: str = "CLEAN_ASSUMED"',
        gate_cmd=[str(ROOT / ".venv" / "Scripts" / "python.exe"), "-m", "pytest", "tests/test_m09_decoder_sampling_forensics.py", "-q"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-09",
        layer="python_fusion",
        file_rel="src/cryptolens_ref/video/fusion_video.py",
        target='"calibrated_video_score": None,\n            "requires_human_review": review,',
        replacement='"calibrated_video_score": 0.99,\n            "requires_human_review": review,',
        gate_cmd=[str(ROOT / ".venv" / "Scripts" / "python.exe"), "-m", "pytest", "tests/test_m09_decoder_sampling_forensics.py", "-q"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-10",
        layer="python_fusion",
        file_rel="src/cryptolens_ref/video/fusion_video.py",
        target='"skipped_stages_imply_authenticity": False,\n            "coverage_complete": sampling.frame_coverage_ratio >= 0.999,',
        replacement='"skipped_stages_imply_authenticity": True,\n            "coverage_complete": sampling.frame_coverage_ratio >= 0.999,',
        gate_cmd=[str(ROOT / ".venv" / "Scripts" / "python.exe"), "-m", "pytest", "tests/test_m09_decoder_sampling_forensics.py", "-q"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-11",
        layer="python_fusion",
        file_rel="src/cryptolens_ref/video/fusion_video.py",
        target='"code": "VCF-01_VALID_PROVENANCE_SUSPICIOUS_VISUAL",',
        replacement='"code": "IGNORED_CONFLICT_OMITTED",',
        gate_cmd=[str(ROOT / ".venv" / "Scripts" / "python.exe"), "-m", "pytest", "tests/test_m09_decoder_sampling_forensics.py", "-q"],
    ),
    MutantSpec(
        mutant_id="M09-MUT-12",
        layer="typescript_worker",
        file_rel="web/src/worker.ts",
        target="if (isMp4BytesOrExt(bytes, req.extensionHint)) {",
        replacement="if (false && isMp4BytesOrExt(bytes, req.extensionHint)) {",
        gate_cmd=["node", "scripts/run_browser_suite.mjs"],
        needs_npm_build=True,
        is_node_json_check=True,
    ),
]


def _run_gate(m: MutantSpec) -> tuple[bool, str]:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    if m.needs_npm_build:
        b = subprocess.run(["npm.cmd", "run", "build"], cwd=ROOT / "web", shell=False, capture_output=True, text=True, timeout=60, env=env)
        if b.returncode != 0:
            return False, f"npm build failed cleanly (mutant killed): {b.stderr[:200]}"
    cwd = (ROOT / "web") if m.is_node_json_check else ROOT
    proc = subprocess.run(m.gate_cmd, cwd=cwd, shell=False, capture_output=True, text=True, timeout=120, env=env)
    if proc.returncode != 0:
        return False, f"non-zero exit {proc.returncode}"
    if m.is_node_json_check:
        data = json.loads(proc.stdout)
        v_out = data["runs"][0]["videoVerifyOut"]
        if not (v_out.get("c2paValid") is True and (v_out.get("chipCount") or 0) >= 1):
            return False, "browser suite failed videoVerifyOut assertion"
    return True, "unexpectedly passed"


def main() -> None:
    results = []
    killed = 0
    for m in MUTANTS:
        fpath = ROOT / m.file_rel
        orig = fpath.read_text(encoding="utf-8")
        if orig.count(m.target) < 1:
            raise RuntimeError(f"Target not found for {m.mutant_id} in {m.file_rel}: {m.target!r}")
        mutated = orig.replace(m.target, m.replacement, 1)
        t0 = time.perf_counter()
        try:
            fpath.write_text(mutated, encoding="utf-8", newline="\n")
            survived, reason = _run_gate(m)
        finally:
            fpath.write_text(orig, encoding="utf-8", newline="\n")
            if m.needs_npm_build:
                subprocess.run(["npm.cmd", "run", "build"], cwd=ROOT / "web", shell=False, capture_output=True, timeout=60)
        elapsed = round(time.perf_counter() - t0, 2)
        status = "SURVIVED" if survived else "KILLED"
        if status == "KILLED":
            killed += 1
        results.append({
            "mutant_id": m.mutant_id,
            "layer": m.layer,
            "file": m.file_rel,
            "status": status,
            "reason": reason,
            "elapsed_secs": elapsed,
        })
        print(f"{m.mutant_id} ({m.layer}): {status} [{elapsed}s] -> {reason}")

    summary = {
        "schema_version": "cryptolens.video_mutation_campaign.v1",
        "mission": "Mission 09: CHRONOS",
        "total_mutants": len(results),
        "killed_count": killed,
        "survived_count": len(results) - killed,
        "kill_rate": round(killed / max(1, len(results)), 4),
        "mutants": results,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"total": len(results), "killed": killed, "survived": len(results) - killed}))
    if killed != len(results):
        sys.exit(1)


if __name__ == "__main__":
    main()
