"""M11-T33 & M11-T34: BASTION release verification, SPDX 2.3 SBOM generation, and build provenance manifest."""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
_CLI_BIN = "cryptolens.exe" if sys.platform == "win32" else "cryptolens"
FORBIDDEN_SUFFIXES = (".onnx", ".pth", ".pt", ".safetensors", ".pem", ".key", ".p12")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_cargo_lock_packages() -> list[dict[str, str]]:
    lock_path = ROOT / "Cargo.lock"
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    pkgs = []
    for p in data.get("package", []):
        pkgs.append(
            {
                "name": str(p.get("name", "")),
                "version": str(p.get("version", "")),
                "source": str(p.get("source", "workspace")),
                "ecosystem": "cargo",
            }
        )
    return pkgs


def _parse_npm_lock_packages() -> list[dict[str, str]]:
    lock_path = ROOT / "web" / "package-lock.json"
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    pkgs = []
    for path_key, info in (data.get("packages") or {}).items():
        name = path_key.split("node_modules/")[-1] if path_key else "cryptolens-browser-lab"
        ver = str(info.get("version") or "0.2.0")
        pkgs.append(
            {
                "name": name,
                "version": ver,
                "license": str(info.get("license") or "NOASSERTION"),
                "ecosystem": "npm",
            }
        )
    return pkgs


def _parse_pip_pins() -> list[dict[str, str]]:
    req_path = ROOT / "requirements-ci.txt"
    pkgs = []
    for raw in req_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, ver = line.split("==", 1)
        pkgs.append({"name": name.strip(), "version": ver.strip(), "ecosystem": "pypi"})
    return pkgs


def main() -> None:
    version = "v0.3.0-preview"
    stage_dir = ROOT / "dist" / f"bastion-{version}"
    ext_dist = ROOT / "web" / "extension-dist"
    cli = ROOT / "target" / "release" / _CLI_BIN
    if not cli.exists():
        raise FileNotFoundError(f"Release CLI missing: {cli}")
    if not ext_dist.exists():
        raise FileNotFoundError(f"Extension dist missing: {ext_dist}")

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    cli_dest = stage_dir / f"cryptolens-{sys.platform}-{version}{cli.suffix}"
    shutil.copy2(cli, cli_dest)

    ext_zip = stage_dir / f"cryptolens-mv3-extension-{version}.zip"
    files = sorted(p for p in ext_dist.rglob("*") if p.is_file())
    with zipfile.ZipFile(ext_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in files:
            rel = f.relative_to(ext_dist).as_posix()
            if f.suffix.lower() in FORBIDDEN_SUFFIXES:
                raise RuntimeError(f"Forbidden artifact inside extension: {rel}")
            zi = zipfile.ZipInfo(rel, date_time=(2026, 12, 15, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, f.read_bytes())

    for doc in ("LICENSE", "NOTICE", "SECURITY.md", "THIRD_PARTY_NOTICES.md"):
        p = ROOT / doc
        if p.exists():
            shutil.copy2(p, stage_dir / doc)

    cargo_pkgs = _parse_cargo_lock_packages()
    npm_pkgs = _parse_npm_lock_packages()
    pypi_pkgs = _parse_pip_pins()

    created_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    rustc_ver = subprocess.check_output(["rustc", "--version"], text=True).strip()
    git_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()

    sbom_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"cryptolens-bastion-{version}",
        "documentNamespace": f"https://github.com/aaryx/CRYPTOLENS/spdx/{version}",
        "creationInfo": {
            "created": created_utc,
            "creators": [
                "Organization: CRYPTOLENS Research Initiative (Aaryan Singh)",
                "Tool: cryptolens-package-m11-release",
            ],
        },
        "packages": [
            {
                "SPDXID": f"SPDXRef-{pkg['ecosystem']}-{idx}",
                "name": pkg["name"],
                "versionInfo": pkg["version"],
                "licenseDeclared": pkg.get("license", "NOASSERTION"),
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:{pkg['ecosystem']}/{pkg['name']}@{pkg['version']}",
                    }
                ],
            }
            for idx, pkg in enumerate(cargo_pkgs + npm_pkgs + pypi_pkgs, start=1)
        ],
    }

    sbom_path = ROOT / "reports" / "mission-11" / "sbom-spdx-2.3.json"
    sbom_path.parent.mkdir(parents=True, exist_ok=True)
    sbom_path.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
    shutil.copy2(sbom_path, stage_dir / "sbom-spdx-2.3.json")

    artifacts = sorted(p for p in stage_dir.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
    (stage_dir / "SHA256SUMS.txt").write_text(
        "\n".join(f"{_sha256_file(p)}  {p.name}" for p in artifacts) + "\n",
        encoding="utf-8",
    )

    prov_manifest = {
        "schema_version": "cryptolens.build_provenance.v1",
        "mission": "Mission 11 BASTION",
        "product_version": version,
        "git_head_sha": git_head,
        "built_at_utc": created_utc,
        "host_os": platform.platform(),
        "rustc_version": rustc_ver,
        "python_version": sys.version.split()[0],
        "extension_unpacked_bytes": sum(f.stat().st_size for f in files),
        "extension_file_count": len(files),
        "bit_for_bit_reproducibility_claimed": False,
        "sbom_package_counts": {
            "cargo_lock": len(cargo_pkgs),
            "npm_lock": len(npm_pkgs),
            "pypi_ci_pins": len(pypi_pkgs),
            "total": len(cargo_pkgs) + len(npm_pkgs) + len(pypi_pkgs),
        },
        "artifacts": [
            {
                "name": p.name,
                "size_bytes": p.stat().st_size,
                "sha256": _sha256_file(p),
            }
            for p in sorted(stage_dir.iterdir())
            if p.is_file()
        ],
    }
    prov_path = ROOT / "reports" / "mission-11" / "build-provenance-manifest.json"
    prov_path.write_text(json.dumps(prov_manifest, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "packaged_ok": True,
                "cli_bytes": cli_dest.stat().st_size,
                "ext_zip_bytes": ext_zip.stat().st_size,
                "ext_unpacked_bytes": prov_manifest["extension_unpacked_bytes"],
                "sbom_total": prov_manifest["sbom_package_counts"]["total"],
            }
        )
    )


if __name__ == "__main__":
    main()
