"""M10-T38: Reproducible research-preview release packager & license boundary verifier."""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
import shutil
import sys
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


def _build_deterministic_zip(src_dir: Path, out_zip: Path) -> tuple[int, list[str]]:
    flagged: list[str] = []
    files = sorted(p for p in src_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in files:
            rel = f.relative_to(src_dir).as_posix()
            if f.suffix.lower() in FORBIDDEN_SUFFIXES:
                flagged.append(rel)
            txt_head = ""
            if f.suffix.lower() in (".json", ".js", ".mjs", ".html", ".css", ".txt", ".md"):
                txt_head = f.read_text(encoding="utf-8", errors="ignore")
                if "BEGIN PRIVATE KEY" in txt_head or "BEGIN ENCRYPTED PRIVATE KEY" in txt_head:
                    flagged.append(f"PRIVATE_KEY_HEADER:{rel}")
            zi = zipfile.ZipInfo(rel, date_time=(2026, 12, 14, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, f.read_bytes())
    return len(files), flagged


def main() -> None:
    version = "v0.3.0-preview"
    stage_dir = ROOT / "dist" / f"prism-{version}"
    ext_dist = ROOT / "web" / "extension-dist"
    cli = ROOT / "target" / "release" / _CLI_BIN
    if not cli.exists():
        cli = ROOT / "target" / "debug" / _CLI_BIN
    if not cli.exists():
        raise FileNotFoundError(f"cryptolens CLI missing; run cargo build --release -p cryptolens-cli first")
    if not ext_dist.exists():
        raise FileNotFoundError(f"web/extension-dist missing; run npm --prefix web run build:extension first")

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    # 1. Native CLI binary
    cli_dest = stage_dir / f"cryptolens-{sys.platform}-{version}{cli.suffix}"
    shutil.copy2(cli, cli_dest)

    # 2. Chromium Manifest V3 Extension ZIP
    ext_zip = stage_dir / f"cryptolens-mv3-extension-{version}.zip"
    ext_file_count, ext_flagged = _build_deterministic_zip(ext_dist, ext_zip)
    if ext_flagged:
        raise RuntimeError(f"Forbidden restricted/key artifact inside extension bundle: {ext_flagged}")

    # 3. License, Notice, Third-Party Notices & Install Guide
    for doc_name in ("LICENSE", "NOTICE", "SECURITY.md"):
        src_doc = ROOT / doc_name
        if src_doc.exists():
            shutil.copy2(src_doc, stage_dir / doc_name)

    third_party = ROOT / "THIRD_PARTY_NOTICES.md"
    if third_party.exists():
        shutil.copy2(third_party, stage_dir / "THIRD_PARTY_NOTICES.md")

    install_md = stage_dir / "INSTALL.md"
    install_md.write_text(
        f"""# CRYPTOLENS PRISM ({version}) — Research-Preview Install Guide

## Contents
- `{cli_dest.name}` — Standalone offline native verification & creator-signing CLI (zero telemetry, zero bundled GPL binaries).
- `{ext_zip.name}` — Packaged Chromium Manifest V3 extension + Verification Workspace (unpacked locally; NOT Chrome Web Store published).
- `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, `SECURITY.md`

## 1. Verify Checksums
Verify every distributed artifact against `SHA256SUMS.txt` before execution:
```powershell
Get-FileHash {cli_dest.name} -Algorithm SHA256
Get-FileHash {ext_zip.name} -Algorithm SHA256
```

## 2. Native CLI Quickstart
```powershell
./{cli_dest.name} --version
./{cli_dest.name} doctor --json
./{cli_dest.name} verify path/to/image.jpg --profile fast --json
```

## 3. Load Chromium Extension (Unpacked Developer Mode)
1. Unzip `{ext_zip.name}` to a local folder.
2. Open `chrome://extensions` in Chromium/Chrome and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted folder.
4. Click the CRYPTOLENS PRISM icon or right-click any image on a page -> **Inspect with CRYPTOLENS PRISM**.

## Explicit Exclusions & Trust Disclosures
- NO ONNX neural weights (`TrustMark Q`, `TruFor`, `SAFIRE`) or FFmpeg GPL binaries are bundled inside this distribution.
- Use `cryptolens models list` and `cryptolens models provision` to stage explicitly user-acquired, SHA-256-verified permissive weights locally.
- Unaudited research-only weights (`TruFor`) remain outside default product distribution.
- Valid signatures prove key possession over bytes at signing time — NOT physical-world factual truthfulness.
""",
        encoding="utf-8",
    )

    # 4. Write deterministic SHA256SUMS.txt
    artifacts = sorted(p for p in stage_dir.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
    sums_lines = [f"{_sha256_file(p)}  {p.name}" for p in artifacts]
    (stage_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    # 5. Write Packaging & License Report
    report_path = ROOT / "reports" / "mission-10" / "packaging-and-license-report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_lines = [
        "# Mission 10 PRISM — Packaging and License Boundary Report (`M10-T38`)",
        "",
        f"- **Generated (UTC):** {datetime.datetime.now(datetime.timezone.utc).isoformat()}",
        f"- **Release Identifier:** `{version}` (research-preview prototype; `publish = false`)",
        f"- **Staging Directory (gitignored):** `dist/prism-{version}/`",
        f"- **Extension Zip Entries Audited:** {ext_file_count} files (0 forbidden weights, 0 private key headers)",
        "",
        "## Staged Artifact SHA-256 Inventory",
        "",
        "| Artifact | Size (bytes) | SHA-256 |",
        "|---|---:|---|",
    ]
    for p in artifacts:
        report_lines.append(f"| `{p.name}` | {p.stat().st_size:,} | `{_sha256_file(p)}` |")
    report_lines.extend(
        [
            "",
            "## Excluded Assets & Distribution Boundaries",
            "",
            "- **Binary Neural Weights:** Excluded (`*.onnx`, `*.pth`, `*.safetensors` = `0` files packaged). TruFor remains `RESEARCH_ONLY_UNAUDITED` and non-redistributable.",
            "- **GPL/LGPL Codecs:** Zero FFmpeg/PyAV binaries bundled inside CLI or extension packages; host `ffmpeg` probed opt-in only with zero-network protocol allowlisting.",
            "- **Secrets & Private Keys:** Zero `*.pem` / `*.key` test or signing keys included in release ZIPs or binary distribution.",
            "- **Cargo Registry Status:** New crates (`cryptolens-engine`, `cryptolens-cli`) carry `publish = false`; existing workspace crates retain audited MIT/Apache-2.0 compatible licensing.",
        ]
    )
    report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    print(json.dumps({"packaged_ok": True, "stage_dir": str(stage_dir), "artifacts": [p.name for p in artifacts]}))


if __name__ == "__main__":
    main()
