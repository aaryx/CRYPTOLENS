"""M11-T28: Targeted Mission 11 BASTION Security Mutation Testing Campaign."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
NPM_BIN = shutil.which("npm") or "npm"

RUST_ENGINE_CLI_TEST_CMD = [
    "cargo",
    "test",
    "-p",
    "cryptolens-engine",
    "-p",
    "cryptolens-cli",
    "-q",
]
RUST_VIDEO_TEST_CMD = ["cargo", "test", "-p", "cryptolens-video", "-q"]
PY_M11_CMD = [PY, "-m", "pytest", "tests/test_m11_bastion_security_and_properties.py", "-q"]
TS_SEC_CMD = ["node", "web/scripts/run_ts_security_tests.mjs"]
EXT_AUDIT_CMD = ["node", "web/scripts/audit_extension.mjs"]

MUTATIONS: list[dict[str, Any]] = [
    {
        "mutant_id": "M11-MUT-01",
        "surface": "rust_bundle_report_digest",
        "file": "crates/cryptolens-engine/src/report.rs",
        "description": "Force report_digest_valid = true bypassing canonical audit_report_digest verification",
        "target": """                                    if let Ok(canon) = canonical_json_string(&parsed_report) {
                                        report_digest_valid = sha256_prefixed(canon.as_bytes())
                                            == manifest.audit_report_digest;
                                    }""",
        "replacement": """                                    report_digest_valid = true;""",
        "test_cmd": RUST_ENGINE_CLI_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-02",
        "surface": "cli_verify_bundle_policy_exit",
        "file": "crates/cryptolens-cli/src/main.rs",
        "description": "Omit !out.policy_satisfied from verify-bundle CLI non-zero exit gate",
        "target": """            if !out.all_artifact_hashes_valid
                || !out.report_digest_valid
                || !out.policy_satisfied
                || (out.signature_present && !out.signature_math_valid)""",
        "replacement": """            if !out.all_artifact_hashes_valid
                || !out.report_digest_valid
                || (out.signature_present && !out.signature_math_valid)""",
        "test_cmd": ["cargo", "test", "-p", "cryptolens-cli", "-q"],
    },
    {
        "mutant_id": "M11-MUT-03",
        "surface": "rust_bundle_confinement",
        "file": "crates/cryptolens-engine/src/report.rs",
        "description": "Disable Windows reserved device name and ADS colon path rejection",
        "target": """    if raw != raw.trim() || raw.contains('\\\\') || raw.contains(':') || raw.starts_with('/') {""",
        "replacement": """    if raw != raw.trim() || raw.contains('\\\\') || raw.starts_with('/') {""",
        "test_cmd": RUST_ENGINE_CLI_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-04",
        "surface": "rust_bundle_mode_consistency",
        "file": "crates/cryptolens-engine/src/report.rs",
        "description": "Silently ignore signed_es256_report_attestation missing bundle_signature",
        "target": """        ("signed_es256_report_attestation", None) => failures.push(
            "Inconsistent manifest: signed_es256_report_attestation missing bundle_signature"
                .into(),
        ),""",
        "replacement": """        ("signed_es256_report_attestation", None) => {}""",
        "test_cmd": RUST_ENGINE_CLI_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-05",
        "surface": "rust_detector_semantics",
        "file": "crates/cryptolens-engine/src/verify.rs",
        "description": "Revert unexecuted native TrustMark card status back to ambiguous 'missing'",
        "target": """        proactive_watermarks: ProactiveWatermarkCard {
            status: "not_executed".into(),
            executed: false,""",
        "replacement": """        proactive_watermarks: ProactiveWatermarkCard {
            status: "missing".into(),
            executed: false,""",
        "test_cmd": RUST_ENGINE_CLI_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-06",
        "surface": "rust_creator_noclobber",
        "file": "crates/cryptolens-engine/src/creator.rs",
        "description": "Disable pre-existing destination & hard-link alias refusal before creator signing",
        "target": """    if std::fs::symlink_metadata(output_path).is_ok() {
        return Err(EngineError::InvalidArguments(format!(
            "Creator output destination '{}' already exists (or is a symlink/hard-link alias); refusing overwrite — specify a new output path",
            output_path.display()
        )));
    }""",
        "replacement": """    if false && std::fs::symlink_metadata(output_path).is_ok() {
        return Err(EngineError::InvalidArguments(format!(
            "Creator output destination '{}' already exists (or is a symlink/hard-link alias); refusing overwrite — specify a new output path",
            output_path.display()
        )));
    }""",
        "test_cmd": RUST_ENGINE_CLI_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-07",
        "surface": "rust_creator_key_cert_spki",
        "file": "crates/cryptolens-engine/src/creator.rs",
        "description": "Bypass P-256 signing private key vs leaf certificate SPKI correspondence check",
        "target": """            if !cert_der.windows(spki_bytes.len()).any(|w| w == spki_bytes) {""",
        "replacement": """            if false && !cert_der.windows(spki_bytes.len()).any(|w| w == spki_bytes) {""",
        "test_cmd": RUST_ENGINE_CLI_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-08",
        "surface": "rust_temporal_commitment",
        "file": "crates/cryptolens-video/src/temporal_commit.rs",
        "description": "Bypass sequential frame_index validation on untrusted TemporalSequenceBundle",
        "target": """        if exp.frame_index as usize != idx {""",
        "replacement": """        if false && exp.frame_index as usize != idx {""",
        "test_cmd": RUST_VIDEO_TEST_CMD,
    },
    {
        "mutant_id": "M11-MUT-09",
        "surface": "ts_mv3_svg_xss_handoff",
        "file": "web/src/extension_background.ts",
        "description": "Allow data:image/svg+xml active-content URIs inside MV3 handoff filter",
        "target": """    if (u.protocol === "data:") {
      const lower = raw.toLowerCase();
      return (
        raw.length <= MAX_RASTER_DATA_URL_LEN &&
        SAFE_DATA_IMAGE_PREFIXES.some((p) => lower.startsWith(p))
      );
    }""",
        "replacement": """    if (u.protocol === "data:") {
      return raw.length <= MAX_RASTER_DATA_URL_LEN;
    }""",
        "test_cmd": TS_SEC_CMD,
        "requires_tsc_emit": True,
    },
    {
        "mutant_id": "M11-MUT-10",
        "surface": "py_model_path_traversal",
        "file": "src/cryptolens_ref/forensics/backend.py",
        "description": "Bypass relative model path traversal check in OfflineForensicOnnxBackend",
        "target": """        if not rel or norm_rel.startswith("/") or ":" in norm_rel or ".." in norm_rel.split("/") or Path(rel).is_absolute():""",
        "replacement": """        if False:""",
        "test_cmd": PY_M11_CMD,
    },
    {
        "mutant_id": "M11-MUT-11",
        "surface": "py_decoder_uri_guard",
        "file": "src/cryptolens_ref/video/decoder.py",
        "description": "Allow forbidden network/concat URI inputs in video decoder validation",
        "target": """    if any(lower.startswith(pref) or pref in lower for pref in FORBIDDEN_URI_PREFIXES):""",
        "replacement": """    if False:""",
        "test_cmd": PY_M11_CMD,
    },
    {
        "mutant_id": "M11-MUT-12",
        "surface": "mv3_manifest_permissions",
        "file": "web/extension-dist/manifest.json",
        "description": "Inject over-privileged <all_urls> host_permissions into packaged MV3 manifest",
        "target": """  "permissions": [
    "activeTab",
    "contextMenus",
    "storage"
  ],""",
        "replacement": """  "permissions": [
    "activeTab",
    "contextMenus",
    "storage"
  ],
  "host_permissions": ["<all_urls>"],""",
        "test_cmd": EXT_AUDIT_CMD,
    },
]


def main() -> None:
    results: list[dict[str, Any]] = []
    killed = 0
    for mut in MUTATIONS:
        fpath = ROOT / mut["file"]
        orig_text = fpath.read_text(encoding="utf-8")
        cnt = orig_text.count(mut["target"])
        assert cnt == 1, f"Expected unique target in {fpath} for {mut['mutant_id']}, got {cnt}"
        try:
            mutated = orig_text.replace(mut["target"], mut["replacement"], 1)
            fpath.write_text(mutated, encoding="utf-8")
            if mut.get("requires_tsc_emit"):
                subprocess.run(
                    [NPM_BIN, "--prefix", "web", "run", "build:extension"],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                )
            proc = subprocess.run(
                mut["test_cmd"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=180,
            )
            is_killed = proc.returncode != 0
            if is_killed:
                killed += 1
            results.append(
                {
                    "mutant_id": mut["mutant_id"],
                    "surface": mut["surface"],
                    "file": mut["file"],
                    "description": mut["description"],
                    "status": "KILLED" if is_killed else "SURVIVED",
                    "test_returncode": proc.returncode,
                }
            )
            print(
                f"[{mut['mutant_id']}] {'KILLED' if is_killed else 'SURVIVED'} (rc={proc.returncode})",
                flush=True,
            )
        finally:
            fpath.write_text(orig_text, encoding="utf-8")
            if mut.get("requires_tsc_emit"):
                subprocess.run(
                    [NPM_BIN, "--prefix", "web", "run", "build:extension"],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                )

    out_path = ROOT / "reports" / "mission-11" / "bastion-mutation-results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema_version": "cryptolens.mutation_campaign.v1",
        "mission": "Mission 11 BASTION",
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_mutants": len(MUTATIONS),
        "killed": killed,
        "survived": len(MUTATIONS) - killed,
        "kill_rate": round(killed / len(MUTATIONS), 4),
        "results": results,
    }
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if killed != len(MUTATIONS):
        sys.exit(1)


if __name__ == "__main__":
    main()
