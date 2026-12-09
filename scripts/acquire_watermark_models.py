"""Explicit offline model acquisition & SHA-256 verification tool for CRYPTOLENS (M04-T03).

Downloads ONLY verified MIT-licensed TrustMark Variant Q ONNX artifacts (`encoder_Q.onnx`
and `decoder_Q.onnx`) from Adobe's official CAI CDN into `models/trustmark/`, inspects
ONNX protobuf/runtime tensor contracts without pickle deserialization, and records exact
SHA-256 digests into `models/model-lock.json`.

Runtime inference MUST NEVER invoke network downloads; pass `--verify-only` in CI/tests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
MODELS_DIR = REPO_ROOT / "models" / "trustmark"
LOCK_PATH = REPO_ROOT / "models" / "model-lock.json"

UPSTREAM_REPO = "https://github.com/adobe/trustmark"
UPSTREAM_COMMIT = "4c60b9fdb4125fca3001f0803e6890a6b55371ac"
LICENSE_NAME = "MIT"
CDN_ROOT = "https://cai-watermark.adobe.net/watermarking/trustmark-models"
MAX_MODEL_BYTES = 128 * 1024 * 1024

ARTIFACTS = [
    {
        "artifact_id": "trustmark-q-encoder",
        "filename": "encoder_Q.onnx",
        "url": f"{CDN_ROOT}/encoder_Q.onnx",
        "role": "encoder",
        "expected_bytes": 17312208,
    },
    {
        "artifact_id": "trustmark-q-decoder",
        "filename": "decoder_Q.onnx",
        "url": f"{CDN_ROOT}/decoder_Q.onnx",
        "role": "decoder",
        "expected_bytes": 47401222,
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def inspect_onnx_contract(path: Path) -> dict:
    import onnx
    import onnxruntime as ort

    model = onnx.load(str(path), load_external_data=False)
    for tensor in model.graph.initializer:
        if tensor.data_location == onnx.TensorProto.EXTERNAL:
            for entry in tensor.external_data:
                if entry.key == "location" and (".." in entry.value or "/" in entry.value or "\\" in entry.value):
                    raise ValueError(f"Unsafe ONNX external_data path rejected: {entry.value!r}")

    opsets = [{"domain": op.domain or "ai.onnx", "version": op.version} for op in model.opset_import]
    sess = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    inputs = [{"name": i.name, "shape": list(i.shape), "type": i.type} for i in sess.get_inputs()]
    outputs = [{"name": o.name, "shape": list(o.shape), "type": o.type} for o in sess.get_outputs()]
    return {
        "ir_version": int(model.ir_version),
        "opsets": opsets,
        "inputs": inputs,
        "outputs": outputs,
        "external_data_used": any(
            t.data_location == onnx.TensorProto.EXTERNAL for t in model.graph.initializer
        ),
    }


def download_bounded(url: str, dest: Path, expected_bytes: int | None) -> None:
    tmp = dest.with_suffix(".onnx.part")
    req = urllib.request.Request(url, headers={"Accept-Encoding": "identity"})
    total = 0
    with urllib.request.urlopen(req, timeout=60) as resp:
        with tmp.open("wb") as out:
            while chunk := resp.read(256 * 1024):
                total += len(chunk)
                if total > MAX_MODEL_BYTES:
                    tmp.unlink(missing_ok=True)
                    raise ValueError(f"Download exceeded MAX_MODEL_BYTES={MAX_MODEL_BYTES}")
                out.write(chunk)
    if expected_bytes is not None and total != expected_bytes:
        tmp.unlink(missing_ok=True)
        raise ValueError(f"Unexpected size for {url}: got {total}, expected {expected_bytes}")
    tmp.replace(dest)


def main() -> int:
    parser = argparse.ArgumentParser(description="Acquire or verify CRYPTOLENS TrustMark ONNX artifacts.")
    parser.add_argument("--verify-only", action="store_true", help="Verify local files against model-lock.json offline.")
    args = parser.parse_args()

    if args.verify_only:
        if not LOCK_PATH.exists():
            print("FAIL: models/model-lock.json not found", file=sys.stderr)
            return 1
        lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
        for entry in lock["artifacts"]:
            fpath = REPO_ROOT / entry["local_path"]
            if not fpath.exists():
                print(f"FAIL: missing model {fpath}", file=sys.stderr)
                return 1
            actual = sha256_file(fpath)
            if actual != entry["sha256"]:
                print(f"FAIL: digest mismatch on {fpath}: {actual} != {entry['sha256']}", file=sys.stderr)
                return 1
            print(f"OK {entry['artifact_id']} {actual} ({fpath.stat().st_size} bytes)")
        return 0

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    locked_entries = []
    for item in ARTIFACTS:
        dest = MODELS_DIR / item["filename"]
        if not dest.exists():
            print(f"Downloading {item['url']} ...")
            download_bounded(item["url"], dest, item["expected_bytes"])
        else:
            print(f"Using cached {dest}")
        digest = sha256_file(dest)
        contract = inspect_onnx_contract(dest)
        locked_entries.append(
            {
                "artifact_id": item["artifact_id"],
                "filename": item["filename"],
                "role": item["role"],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_commit": UPSTREAM_COMMIT,
                "origin_url": item["url"],
                "code_license": LICENSE_NAME,
                "weight_license": LICENSE_NAME,
                "serialization_format": "ONNX",
                "local_path": f"models/trustmark/{item['filename']}",
                "size_bytes": dest.stat().st_size,
                "sha256": digest,
                "onnx_contract": contract,
            }
        )

    lock_doc = {
        "schema_version": "1.0.0",
        "mission": "Mission 04: SIGNUM",
        "policy": "Offline runtime loading strictly enforces SHA-256 verification against this lockfile; zero network downloads at inference time.",
        "artifacts": locked_entries,
    }
    LOCK_PATH.write_text(json.dumps(lock_doc, indent=2), encoding="utf-8")
    print(json.dumps(lock_doc, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
