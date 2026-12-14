"""M10-T37: Targeted PRISM Product Security Mutation Testing Campaign."""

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

RUST_TEST_CMD = ["cargo", "test", "-p", "cryptolens-engine", "-p", "cryptolens-cli", "-q"]
PY_TEST_CMD = [PY, "-m", "pytest", "tests/test_m10_product_and_parity.py", "-q"]
TS_TEST_CMD = ["node", "web/scripts/run_ts_security_tests.mjs"]
EXT_AUDIT_CMD = ["node", "web/scripts/audit_extension.mjs"]

MUTATIONS: list[dict[str, Any]] = [
    {
        "mutant_id": "M10-MUT-01",
        "surface": "rust_engine",
        "file": "crates/cryptolens-engine/src/report.rs",
        "description": "Disable shareable path redaction by returning raw path under ShareableDefault",
        "target": """        RedactMode::ShareableDefault => raw
            .trim_end_matches(['/', '\\\\'])
            .rsplit(['/', '\\\\'])
            .next()
            .filter(|s| !s.is_empty())
            .map_or_else(|| "redacted-media".into(), ToString::to_string),""",
        "replacement": """        RedactMode::ShareableDefault => raw.to_string(),""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-02",
        "surface": "rust_engine",
        "file": "crates/cryptolens-engine/src/report.rs",
        "description": "Disable HTML escaping for '<' and '>' allowing injected script tags",
        "target": """            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),""",
        "replacement": """            '<' => out.push('<'),
            '>' => out.push('>'),""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-03",
        "surface": "rust_engine",
        "file": "crates/cryptolens-engine/src/report.rs",
        "description": "Bypass artifact SHA-256 verification inside verify_evidence_bundle",
        "target": """                if actual != art.sha256 {
                    failures.push(format!(
                        "Digest mismatch for {}: expected {}, got {actual}",
                        art.relative_path, art.sha256
                    ));
                }""",
        "replacement": """                if false && actual != art.sha256 {
                    failures.push(format!(
                        "Digest mismatch for {}: expected {}, got {actual}",
                        art.relative_path, art.sha256
                    ));
                }""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-04",
        "surface": "rust_engine",
        "file": "crates/cryptolens-engine/src/models.rs",
        "description": "Accept mismatched local model SHA-256 during local model provisioning",
        "target": """    if actual_sha != target.expected_sha256 {
        return Err(EngineError::ModelGovernance(format!(
            "SHA-256 mismatch for '{model_id}': expected {}, got {actual_sha}; artifact rejected",
            target.expected_sha256
        )));
    }""",
        "replacement": """    if false && actual_sha != target.expected_sha256 {
        return Err(EngineError::ModelGovernance(format!(
            "SHA-256 mismatch for '{model_id}': expected {}, got {actual_sha}; artifact rejected",
            target.expected_sha256
        )));
    }""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-05",
        "surface": "rust_engine",
        "file": "crates/cryptolens-engine/src/creator.rs",
        "description": "Disable creator same-file overwrite guard (input == output)",
        "target": """        if cin == cout {
            return Err(EngineError::InvalidArguments(
                "Output path must differ from source media path (never overwrite original media)"
                    .into(),
            ));
        }""",
        "replacement": """        if false && cin == cout {
            return Err(EngineError::InvalidArguments(
                "Output path must differ from source media path (never overwrite original media)"
                    .into(),
            ));
        }""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-06",
        "surface": "rust_cli",
        "file": "crates/cryptolens-cli/src/main.rs",
        "description": "Suppress exit code 6 on --fail-on-integrity-violation inside verify",
        "target": """    if args.fail_on_integrity_violation
        && !rep.warning_tiers.verified_cryptographic_failures.is_empty()
    {
        return Ok(6);
    }""",
        "replacement": """    if false && args.fail_on_integrity_violation
        && !rep.warning_tiers.verified_cryptographic_failures.is_empty()
    {
        return Ok(6);
    }""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-07",
        "surface": "rust_cli",
        "file": "crates/cryptolens-cli/src/main.rs",
        "description": "Allow directory recursion in batch command without --recursive flag",
        "target": """        if sym_meta.is_dir() {
            if !recursive {
                return Err(EngineError::InvalidArguments(format!(
                    "Directory '{}' requires --recursive to traverse explicitly",
                    p.display()
                )));
            }""",
        "replacement": """        if sym_meta.is_dir() {
            if false && !recursive {
                return Err(EngineError::InvalidArguments(format!(
                    "Directory '{}' requires --recursive to traverse explicitly",
                    p.display()
                )));
            }""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-08",
        "surface": "rust_cli",
        "file": "crates/cryptolens-cli/src/main.rs",
        "description": "Bypass verify-bundle non-zero failure exit code 4",
        "target": """            if !out.all_artifact_hashes_valid
                || (out.signature_present && !out.signature_math_valid)
            {
                return Ok(4);
            }""",
        "replacement": """            if false && (!out.all_artifact_hashes_valid
                || (out.signature_present && !out.signature_math_valid))
            {
                return Ok(4);
            }""",
        "test_cmd": RUST_TEST_CMD,
    },
    {
        "mutant_id": "M10-MUT-09",
        "surface": "ts_extension",
        "file": "web/src/extension_background.ts",
        "description": "Permit unsafe javascript: URL inside MV3 right-click handoff filter",
        "target": """    return u.protocol === "https:" || u.protocol === "http:" || u.protocol === "data:";""",
        "replacement": """    return u.protocol === "https:" || u.protocol === "http:" || u.protocol === "data:" || u.protocol === "javascript:";""",
        "test_cmd": TS_TEST_CMD,
        "pre_cmd": ["npm", "--prefix", "web", "run", "typecheck"],
        "requires_tsc_emit": True,
    },
    {
        "mutant_id": "M10-MUT-10",
        "surface": "ts_extension",
        "file": "web/src/audit_adapter.ts",
        "description": "Inject uncalibrated numeric calibrated_video_score instead of strict null",
        "target": """      calibrated_video_score: null,""",
        "replacement": """      calibrated_video_score: 0.91 as unknown as null,""",
        "test_cmd": TS_TEST_CMD,
        "requires_tsc_emit": True,
    },
    {
        "mutant_id": "M10-MUT-11",
        "surface": "mv3_manifest_audit",
        "file": "web/extension-dist/manifest.json",
        "description": "Inject forbidden <all_urls> host_permissions into packaged MV3 manifest",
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
        assert orig_text.count(mut["target"]) == 1, f"Target pattern not unique in {fpath}: {mut['mutant_id']}"
        try:
            mutated = orig_text.replace(mut["target"], mut["replacement"], 1)
            fpath.write_text(mutated, encoding="utf-8")
            if mut.get("requires_tsc_emit"):
                subprocess.run([NPM_BIN, "--prefix", "web", "run", "build:extension"], cwd=ROOT, check=False, capture_output=True)
            proc = subprocess.run(mut["test_cmd"], cwd=ROOT, capture_output=True, text=True, timeout=180)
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
            print(f"[{mut['mutant_id']}] {'KILLED' if is_killed else 'SURVIVED'} (rc={proc.returncode})", flush=True)
        finally:
            fpath.write_text(orig_text, encoding="utf-8")
            if mut.get("requires_tsc_emit"):
                subprocess.run([NPM_BIN, "--prefix", "web", "run", "build:extension"], cwd=ROOT, check=False, capture_output=True)

    # Restore clean artifacts and verify zero survivors before saving report
    out_path = ROOT / "reports" / "mission-10" / "product-mutation-results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema_version": "cryptolens.mutation_campaign.v1",
        "mission": "Mission 10 PRISM",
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
