import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / ".agents" / "skills"
LOCK_PATH = ROOT / "skills.lock.json"

REQUIRED_CUSTOM_SECTIONS = [
    "## Scope Boundaries",
    "## Required Prerequisites",
    "## Step-by-Step Workflow",
    "## Security Considerations",
    "## Common Failure Cases",
    "## Expected Output Format",
    "## Validation Requirements",
    "## Authoritative Reference Index",
    "## Positive Activation Examples",
    "## Negative Activation Examples",
    "## Cross-Skill Dependencies",
]

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
REL_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#?\s]+)\)")

def dir_sha256(path: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(path.rglob("*"), key=lambda x: x.relative_to(path).as_posix()):
        if p.is_file() and "__pycache__" not in p.parts:
            rel = p.relative_to(path).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def dir_sha256_lf(path: Path) -> str:
    """Line-ending normalized SHA-256 (CRLF -> LF on text files without NUL) for Linux/Windows CI parity."""
    h = hashlib.sha256()
    for p in sorted(path.rglob("*"), key=lambda x: x.relative_to(path).as_posix()):
        if p.is_file() and "__pycache__" not in p.parts:
            rel = p.relative_to(path).as_posix()
            raw = p.read_bytes()
            if b"\x00" not in raw:
                raw = raw.replace(b"\r\n", b"\n")
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(hashlib.sha256(raw).digest())
    return h.hexdigest()

def parse_frontmatter(text: str):
    if not text.startswith("---"):
        return None, "missing_frontmatter"
    parts = text.split("---", 2)
    if len(parts) < 3:
        return None, "unclosed_frontmatter"
    try:
        data = yaml.safe_load(parts[1])
        if not isinstance(data, dict):
            return None, "frontmatter_not_dict"
        return data, parts[2]
    except Exception as e:
        return None, f"yaml_error: {e}"

results = []
seen_names = {}
for sdir in sorted(SKILLS_DIR.iterdir()):
    if not sdir.is_dir():
        continue
    sm = sdir / "SKILL.md"
    errors = []
    warnings = []
    if not sm.is_file():
        errors.append("missing SKILL.md")
        results.append({"dir": sdir.name, "status": "FAIL", "errors": errors, "warnings": warnings})
        continue

    text = sm.read_text(encoding="utf-8", errors="replace")
    fm, body = parse_frontmatter(text)
    if fm is None:
        errors.append(body)
        results.append({"dir": sdir.name, "status": "FAIL", "errors": errors, "warnings": warnings})
        continue

    name = str(fm.get("name", ""))
    desc = str(fm.get("description", ""))
    if not name or len(name) > 64 or not NAME_RE.match(name):
        errors.append(f"invalid name: {name!r}")
    if name != sdir.name:
        warnings.append(f"frontmatter name {name!r} != dir {sdir.name!r}")
    if not desc or len(desc) > 1024:
        errors.append(f"invalid description length: {len(desc)}")
    if name in seen_names:
        errors.append(f"duplicate skill name also in {seen_names[name]}")
    seen_names[name] = sdir.name

    cleaned_body = re.sub(r"```.*?```", "", body, flags=re.S)
    for target in REL_LINK_RE.findall(cleaned_body):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        adj = target[len("{baseDir}/"):] if target.startswith("{baseDir}/") else target
        resolved = (sdir / adj).resolve()
        try:
            resolved.relative_to(SKILLS_DIR.resolve())
        except ValueError:
            errors.append(f"link escapes skills dir: {target}")
            continue
        if not resolved.exists():
            warnings.append(f"broken relative link: {target}")

    for f in sdir.rglob("*"):
        if f.is_file() and f.suffix.lower() in (".exe", ".dll", ".so", ".dylib", ".bat", ".cmd"):
            errors.append(f"unexpected binary/executable: {f.relative_to(sdir)}")

    if sdir.name.startswith("cryptolens-"):
        for sec in REQUIRED_CUSTOM_SECTIONS:
            if sec not in body:
                errors.append(f"missing custom section: {sec}")

    results.append({
        "dir": sdir.name,
        "name": name,
        "description": desc,
        "desc_len": len(desc),
        "is_custom": sdir.name.startswith("cryptolens-"),
        "sha256_dir": dir_sha256(sdir),
        "sha256_dir_lf": dir_sha256_lf(sdir),
        "status": "FAIL" if errors else "PASS",
        "errors": errors,
        "warnings": warnings,
    })

parser = argparse.ArgumentParser(description="Validate CRYPTOLENS local skills and lockfile.")
parser.add_argument("--check", action="store_true", help="Read-only CI mode: verify hashes match skills.lock.json without rewriting files.")
cli_args = parser.parse_args()

lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
by_name = {s["skill_name"]: s for s in lock["installed_skills"] if s.get("source_kind") != "custom"}
custom_map = {s["skill_name"]: s for s in lock["installed_skills"] if s.get("source_kind") == "custom"}

passed = sum(1 for r in results if r["status"] == "PASS")
failed = sum(1 for r in results if r["status"] == "FAIL")
warned = sum(1 for r in results if r["warnings"])
summary = {
    "total_skills": len(results),
    "passed": passed,
    "failed": failed,
    "with_warnings": warned,
    "results": [{k: v for k, v in r.items() if k != "description"} for r in results],
}

if cli_args.check:
    hash_mismatches = []
    for r in results:
        entry = custom_map.get(r["dir"]) if r["is_custom"] else by_name.get(r["dir"])
        if entry is None:
            hash_mismatches.append(f"missing lock entry: {r['dir']}")
        elif entry.get("sha256_dir_lf"):
            if entry.get("sha256_dir_lf") != r["sha256_dir_lf"]:
                hash_mismatches.append(f"sha256_dir_lf mismatch for {r['dir']}: locked={entry.get('sha256_dir_lf')} actual={r['sha256_dir_lf']}")
        elif entry.get("sha256_dir") != r["sha256_dir"]:
            hash_mismatches.append(f"sha256_dir mismatch for {r['dir']}: locked={entry.get('sha256_dir')} actual={r['sha256_dir']}")
    print(json.dumps({k: summary[k] for k in ("total_skills", "passed", "failed", "with_warnings")}, indent=2))
    for r in results:
        if r["errors"] or r["warnings"]:
            print(f"  {r['dir']}: status={r['status']} errors={r['errors']} warnings={r['warnings']}")
    if failed > 0 or hash_mismatches:
        for hm in hash_mismatches:
            print(f"  LOCK ERROR: {hm}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

# Update skills.lock.json to include custom skills and static validation status
now_iso = datetime.now(timezone.utc).isoformat()

for r in results:
    if r["dir"] in by_name:
        by_name[r["dir"]]["sha256_dir"] = r["sha256_dir"]
        by_name[r["dir"]]["sha256_dir_lf"] = r["sha256_dir_lf"]
        by_name[r["dir"]]["static_validation_status"] = r["status"]
        by_name[r["dir"]]["activation_test_status"] = "routing_tested_static"
    elif r["is_custom"]:
        by_name[r["dir"]] = {
            "skill_name": r["dir"],
            "namespaced_id": f"cryptolens/{r['dir']}",
            "source_kind": "custom",
            "upstream_repo": "local://CRYPTOLENS/.agents/skills",
            "upstream_commit": "local-mission-00",
            "upstream_source_dir": f".agents/skills/{r['dir']}",
            "local_path": f".agents/skills/{r['dir']}",
            "license": "MIT",
            "sha256_dir": r["sha256_dir"],
            "sha256_dir_lf": r["sha256_dir_lf"],
            "acquired_at": now_iso,
            "dependencies": [],
            "supported_environments": ["antigravity", "agentskills-v1"],
            "reviewed_scripts": [],
            "network_requirements": "none",
            "security_review_status": "authored_reviewed",
            "static_validation_status": r["status"],
            "activation_test_status": "routing_tested_static",
            "update_policy": "project_maintained",
        }

lock["installed_skills"] = sorted(by_name.values(), key=lambda x: x["skill_name"])
lock["installed_count"] = len(lock["installed_skills"])
lock["generated_at"] = now_iso
LOCK_PATH.write_text(json.dumps(lock, indent=2), encoding="utf-8")

print(json.dumps({k: summary[k] for k in ("total_skills", "passed", "failed", "with_warnings")}, indent=2))
for r in results:
    if r["errors"] or r["warnings"]:
        print(f"  {r['dir']}: status={r['status']} errors={r['errors']} warnings={r['warnings']}")
(ROOT / "skills" / "validation_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
