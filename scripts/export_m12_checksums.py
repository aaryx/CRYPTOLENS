"""M12-T31: Generate deterministic SHA-256 verification manifests across research artifacts."""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_SUMS = ROOT / "research" / "artifact" / "CHECKSUMS.sha256"

TARGET_DIRS = [
    "research/paper",
    "research/evaluation",
    "research/methodology",
    "research/figures",
    "schemas",
    "datasets/mission-07",
    "datasets/mission-08",
    "datasets/mission-09",
    "datasets/mission-12",
]


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    lines = []
    for d in TARGET_DIRS:
        dp = ROOT / d
        if not dp.exists():
            continue
        for p in sorted(dp.rglob("*")):
            if p.is_file() and p != OUT_SUMS:
                rel = str(p.relative_to(ROOT)).replace("\\", "/")
                lines.append(f"{_sha256(p)}  {rel}")
    OUT_SUMS.parent.mkdir(parents=True, exist_ok=True)
    OUT_SUMS.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[M12-CHECKSUMS] Wrote {len(lines)} SHA-256 entries to {OUT_SUMS}")


if __name__ == "__main__":
    main()
