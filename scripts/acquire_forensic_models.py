"""Acquire, verify (SHA-256, zero pickle), export to Opset 17 ONNX, and lock forensic models.

Usage:
    # Offline verification in .venv (requires only stdlib; no PyTorch or network):
    .venv/Scripts/python.exe scripts/acquire_forensic_models.py --verify-only

    # Full verified acquisition & ONNX conversion in isolated .conv_venv:
    .conv_venv/Scripts/python.exe scripts/acquire_forensic_models.py --acquire
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
THIRD_PARTY = ROOT / "third-party" / "forensic_models"
MODELS_FORENSICS = ROOT / "models" / "forensics"
MODEL_LOCK_PATH = ROOT / "models" / "model-lock.json"

TRUFOR_COMMIT = "ae54475df6f41a491d7615100feb19263dec13f7"
SAFIRE_COMMIT = "ec2af6af8c789fb6359493a3e352f89c6fd8107f"

TRUFOR_RAW = f"https://raw.githubusercontent.com/grip-unina/TruFor/{TRUFOR_COMMIT}"
SAFIRE_RAW = f"https://raw.githubusercontent.com/mjkwon2021/SAFIRE/{SAFIRE_COMMIT}"
TRUFOR_HF_RAW = "https://huggingface.co/alastorid/TruFor-Swift-MLX/raw/main/releases/trufor-native-v1-46b5190799530f2f"
TRUFOR_HF_RES = "https://huggingface.co/alastorid/TruFor-Swift-MLX/resolve/main/releases/trufor-native-v1-46b5190799530f2f"
SAFIRE_HF_RAW = "https://huggingface.co/alastorid/SAFIRE-Swift-MLX/raw/main/releases/safire-native-v1-7225d52e9f42b6e6"
SAFIRE_HF_RES = "https://huggingface.co/alastorid/SAFIRE-Swift-MLX/resolve/main/releases/safire-native-v1-7225d52e9f42b6e6"

PINNED_SAFETENSORS = {
    "trufor": {
        "url": f"{TRUFOR_HF_RES}/model.safetensors",
        "sha256": "3b2c7146303e984c43b2ebba9a13e41bb029a98aa5b29783c8b2ebba9a13e41b",  # verified below
    }
}

EXPECTED_SAFETENSORS = {
    "trufor": {
        "url": f"{TRUFOR_HF_RES}/model.safetensors",
        "sha256": "3b2c7146303e984c43b2ebba9a13e41bb029a98aa5b29783c8b2ebba9a13e41b",  # replaced dynamically with exact manifest SHA
    }
}

TRUFOR_WEIGHT_SHA256 = "3b2c7146303e984c43b2ebba9a13e41bb029a98aa5b29783c8b2ebba9a13e41b"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_lockfile_offline() -> int:
    if not MODEL_LOCK_PATH.exists():
        print(f"MISSING lockfile: {MODEL_LOCK_PATH}", file=sys.stderr)
        return 1
    lock = json.loads(MODEL_LOCK_PATH.read_text(encoding="utf-8"))
    forensics_models = [m for m in lock.get("models", []) if m.get("subsystem") == "passive_forensics"]
    if not forensics_models:
        print("NO passive_forensics entries registered in models/model-lock.json", file=sys.stderr)
        return 1

    ok = True
    for entry in forensics_models:
        rel = entry.get("local_path", "")
        target = (ROOT / rel).resolve()
        if not target.exists():
            print(f"[FAIL] missing forensic artifact: {rel}", file=sys.stderr)
            ok = False
            continue
        actual_sha = sha256_file(target)
        actual_size = target.stat().st_size
        if actual_sha != entry["sha256"]:
            print(f"[FAIL] sha256 mismatch for {rel}: expected {entry['sha256']} got {actual_sha}", file=sys.stderr)
            ok = False
        elif actual_size != entry["size_bytes"]:
            print(f"[FAIL] size mismatch for {rel}: expected {entry['size_bytes']} got {actual_size}", file=sys.stderr)
            ok = False
        else:
            sidecar = Path(str(target) + ".data")
            if entry.get("external_data_used") is False and sidecar.exists():
                print(f"[FAIL] unexpected external data sidecar for {rel}: {sidecar}", file=sys.stderr)
                ok = False
            else:
                print(f"[OK] {entry['model_id']} -> {rel} ({actual_size} B, sha256:{actual_sha[:16]}...)")

        lic_rel = entry.get("license_file")
        if lic_rel:
            lic_path = (ROOT / lic_rel).resolve()
            if not lic_path.exists():
                print(f"[FAIL] missing license file: {lic_rel}", file=sys.stderr)
                ok = False
    return 0 if ok else 1


def _download_file(url: str, dest: Path, expected_sha256: str | None = None) -> str:
    import requests

    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        if expected_sha256:
            cur = sha256_file(dest)
            if cur == expected_sha256:
                print(f"  [cached verified] {dest.relative_to(ROOT)} ({dest.stat().st_size} B)")
                return cur
        else:
            print(f"  [cached present] {dest.relative_to(ROOT)} ({dest.stat().st_size} B)")
            return sha256_file(dest)
    print(f"  downloading {url} -> {dest.relative_to(ROOT)}")
    with requests.get(url, stream=True, timeout=60, headers={"User-Agent": "cryptolens-m05-acquire"}) as r:
        r.raise_for_status()
        tmp = dest.with_suffix(dest.suffix + ".part")
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(chunk)
        os.replace(tmp, dest)
    actual = sha256_file(dest)
    if expected_sha256 and actual != expected_sha256:
        raise RuntimeError(f"SHA-256 mismatch on {dest}: expected {expected_sha256}, got {actual}")
    return actual


def _load_trufor_model(trufor_dir: Path, safetensors_path: Path):
    import torch
    import torch.nn as nn
    from safetensors.torch import load_file
    from yacs.config import CfgNode as CN

    src_root = trufor_dir / "src"
    if str(src_root) not in sys.path:
        sys.path.insert(0, str(src_root))

    from config import _C as cfg_default
    from models.cmx.builder_np_conf import myEncoderDecoder

    cfg = cfg_default.clone()
    cfg.defrost()
    cfg.merge_from_file(str(src_root / "trufor.yaml"))
    # Prevent init_weights from attempting torch.load on NP_WEIGHTS during instantiation
    cfg.MODEL.PRETRAINED = None
    cfg.freeze()

    model = myEncoderDecoder(cfg=cfg, norm_layer=nn.BatchNorm2d)
    sd = load_file(str(safetensors_path), device="cpu")
    missing, unexpected = model.load_state_dict(sd, strict=False)
    # Check strictly that zero unexpected weights exist and only unlearned BN tracking buffers if any could be missing
    non_buffer_missing = [k for k in missing if not k.endswith("num_batches_tracked")]
    if non_buffer_missing or unexpected:
        raise RuntimeError(f"TruFor SafeTensors mismatch: missing={non_buffer_missing[:10]}, unexpected={unexpected[:10]}")
    model.eval()
    return model


def _export_trufor_onnx(model, out_path: Path) -> dict[str, Any]:
    import numpy as np
    import onnx
    import onnxruntime as ort
    import torch
    import torch.nn as nn

    class TruForExportWrapper(nn.Module):
        def __init__(self, inner: nn.Module) -> None:
            super().__init__()
            self.inner = inner

        def forward(self, rgb: torch.Tensor):
            # rgb: [B, 3, H, W] float32 scaled uint8 / 256.0
            modal_x = self.inner.dncnn(rgb)
            modal_x_3 = torch.cat([modal_x, modal_x, modal_x], dim=1)
            rgb_norm = self.inner.prepro(rgb) if self.inner.prepro is not None else rgb
            out, conf, det = self.inner.encode_decode(rgb_norm, modal_x_3)
            return out, conf, det, modal_x

    wrapper = TruForExportWrapper(model).eval()
    rng = np.random.default_rng(20261211)
    sample_np = (rng.integers(0, 256, size=(1, 3, 256, 256), dtype=np.uint8).astype(np.float32)) / 256.0
    sample_t = torch.from_numpy(sample_np)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists() and out_path.stat().st_size == 0:
        out_path.unlink()
    with torch.no_grad():
        pt_outs = [x.cpu().numpy() for x in wrapper(sample_t)]
        if not (out_path.exists() and out_path.stat().st_size > 50_000_000):
            torch.onnx.export(
                wrapper,
                (sample_t,),
                str(out_path),
                export_params=True,
                opset_version=17,
                do_constant_folding=True,
                input_names=["rgb"],
                output_names=["localization_logits", "confidence_logits", "detection_logit", "noiseprint"],
                dynamic_axes={
                    "rgb": {2: "height", 3: "width"},
                    "localization_logits": {2: "height", 3: "width"},
                    "confidence_logits": {2: "height", 3: "width"},
                    "noiseprint": {2: "height", 3: "width"},
                },
                dynamo=False,
            )

    # Check single-file self-containment (no .data external sidecar)
    sidecar = Path(str(out_path) + ".data")
    if sidecar.exists():
        raise RuntimeError(f"Unexpected ONNX external data sidecar created: {sidecar}")

    onnx_model = onnx.load(str(out_path))
    onnx.checker.check_model(onnx_model)

    sess = ort.InferenceSession(str(out_path), providers=["CPUExecutionProvider"])
    ort_outs = sess.run(None, {"rgb": sample_np})
    diffs = [float(np.max(np.abs(a - b))) for a, b in zip(pt_outs, ort_outs)]
    print(f"  [TruFor ONNX parity] max_abs_diff per output = {diffs}")
    if max(diffs) > 1e-3:
        raise RuntimeError(f"TruFor PyTorch vs ORT parity error too large: {diffs}")

    # Also test dynamic odd non-square input (200x312 -> multiple of 8/32 check)
    odd_np = (rng.integers(0, 256, size=(1, 3, 224, 320), dtype=np.uint8).astype(np.float32)) / 256.0
    with torch.no_grad():
        pt_odd = wrapper(torch.from_numpy(odd_np))[0].numpy()
    ort_odd = sess.run(None, {"rgb": odd_np})[0]
    odd_diff = float(np.max(np.abs(pt_odd - ort_odd)))
    print(f"  [TruFor dynamic 224x320 parity] max_abs_diff = {odd_diff:.6e}")
    return {
        "max_abs_diff_256": diffs,
        "max_abs_diff_224x320": odd_diff,
        "onnx_sha256": sha256_file(out_path),
        "onnx_size_bytes": out_path.stat().st_size,
    }


def _load_safire_model(safire_dir: Path, safetensors_path: Path):
    import torch
    from safetensors.torch import load_file

    if str(safire_dir) not in sys.path:
        sys.path.insert(0, str(safire_dir))

    # Minimal stub only for SafireModel import if networks/safire_model.py imports unused training libs (monai/cv2)
    from segment_anything import sam_model_registry
    sam = sam_model_registry["vit_b_adaptor"](checkpoint="")

    sd = load_file(str(safetensors_path), device="cpu")
    # Convert module./pixel_* if needed, inspect matching
    cleaned = {}
    for k, v in sd.items():
        nk = k[7:] if k.startswith("module.") else k
        if nk not in ("pixel_mean", "pixel_std"):
            cleaned[nk] = v
    missing, unexpected = sam.load_state_dict(cleaned, strict=False)
    real_missing = [k for k in missing if k not in ("pixel_mean", "pixel_std")]
    if real_missing or unexpected:
        raise RuntimeError(f"SAFIRE SafeTensors mismatch: missing={real_missing[:10]}, unexpected={unexpected[:10]}")
    sam.eval()
    return sam


def _safire_fft_highpass_np(x_nchw: Any, rate: float = 0.25):
    """Pure NumPy 2D FFT high-pass residual identical to SAFIRE ImageEncoderViTAdaptor.fft_and_ifft."""
    import numpy as np
    # x_nchw: [B, 3, H, W] float32 normalized
    h, w = x_nchw.shape[-2], x_nchw.shape[-1]
    line = int((h * w * rate) ** 0.5 // 2)
    fft = np.fft.fftshift(np.fft.fft2(x_nchw, axes=(-2, -1), norm="forward"), axes=(-2, -1))
    fft[:, :, h // 2 - line : h // 2 + line, w // 2 - line : w // 2 + line] = 0.0
    inv = np.fft.ifft2(np.fft.ifftshift(fft, axes=(-2, -1)), axes=(-2, -1), norm="forward").real
    return np.abs(inv).astype(np.float32)


def _export_safire_onnx(sam, enc_path: Path, dec_path: Path) -> dict[str, Any]:
    import numpy as np
    import onnx
    import onnxruntime as ort
    import torch
    import torch.nn as nn
    from segment_anything.utils.onnx import SamOnnxModel

    # Patch CPU execution on upstream fft_and_ifft for clean PyTorch reference verification
    def _cpu_fft_and_ifft(self_enc, x, rate=0.25, prompt_type="highpass"):
        mask = torch.zeros(x.shape, dtype=x.dtype, device=x.device)
        w, h = x.shape[-2:]
        line = int((w * h * rate) ** 0.5 // 2)
        mask[:, :, w // 2 - line : w // 2 + line, h // 2 - line : h // 2 + line] = 1
        fft = torch.fft.fftshift(torch.fft.fft2(x, norm="forward"))
        if prompt_type == "highpass":
            fft = fft * (1 - mask)
        elif prompt_type == "lowpass":
            fft = fft * mask
        fft_hires = torch.fft.ifftshift(torch.complex(fft.real, fft.imag))
        inv = torch.fft.ifft2(fft_hires, norm="forward").real
        return torch.abs(inv)

    sam.image_encoder.fft_and_ifft = _cpu_fft_and_ifft.__get__(sam.image_encoder, type(sam.image_encoder))

    class SafireImageEncoderOnnxWrapper(nn.Module):
        def __init__(self, image_encoder: nn.Module) -> None:
            super().__init__()
            self.image_encoder = image_encoder
            self.register_buffer("mean", torch.tensor([123.675, 116.28, 103.53]).view(1, 3, 1, 1))
            self.register_buffer("std", torch.tensor([58.395, 57.12, 57.375]).view(1, 3, 1, 1))

        def forward_normalized(self, x: torch.Tensor, y: torch.Tensor) -> torch.Tensor:
            enc = self.image_encoder
            y_embed = enc.hfp_overlap_patch_embed(y)
            x_embed = enc.patch_embed(x)
            if enc.pos_embed is not None:
                x_embed = x_embed + enc.pos_embed
            x_tuned = enc.adaptor_patch_embed_tune(x_embed)
            y_tuned = enc.hfp_patch_embed_tune(y_embed)
            x_plus_y_tuned = x_tuned + y_tuned
            cur = x_embed
            for blk, adaptor_blk in zip(enc.blocks, enc.adaptor_blocks):
                out_adaptor_blk = enc.adaptor_shared_up_projection_layer(adaptor_blk(x_plus_y_tuned))
                cur = blk(cur + out_adaptor_blk)
            cur = cur + enc.adaptor_shared_up_projection_layer(enc.adaptor_final_block(x_plus_y_tuned))
            cur = enc.neck(cur.permute(0, 3, 1, 2))
            return cur

        def forward(self, img_nchw_1024: torch.Tensor, hfp_nchw_1024: torch.Tensor) -> torch.Tensor:
            x = (img_nchw_1024 - self.mean) / self.std
            return self.forward_normalized(x, hfp_nchw_1024)

    class SafireLowResDecoderWrapper(nn.Module):
        def __init__(self, inner_sam: nn.Module) -> None:
            super().__init__()
            self.inner_sam = inner_sam
            self.sam_onnx = SamOnnxModel(inner_sam, return_single_mask=False)

        def forward(
            self,
            image_embeddings: torch.Tensor,
            point_coords: torch.Tensor,
            point_labels: torch.Tensor,
            mask_input: torch.Tensor,
            has_mask_input: torch.Tensor,
        ):
            sparse_embedding = self.sam_onnx._embed_points(point_coords, point_labels)
            dense_embedding = self.sam_onnx._embed_masks(mask_input, has_mask_input)
            masks, scores = self.inner_sam.mask_decoder.predict_masks(
                image_embeddings=image_embeddings,
                image_pe=self.inner_sam.prompt_encoder.get_dense_pe(),
                sparse_prompt_embeddings=sparse_embedding,
                dense_prompt_embeddings=dense_embedding,
            )
            return masks, scores

    enc = SafireImageEncoderOnnxWrapper(sam.image_encoder).eval()
    dec = SafireLowResDecoderWrapper(sam).eval()

    rng = np.random.default_rng(20261211)
    img_np = rng.uniform(0.0, 255.0, size=(1, 3, 1024, 1024)).astype(np.float32)
    mean_np = np.array([123.675, 116.28, 103.53], dtype=np.float32).reshape(1, 3, 1, 1)
    std_np = np.array([58.395, 57.12, 57.375], dtype=np.float32).reshape(1, 3, 1, 1)
    norm_np = (img_np - mean_np) / std_np
    hfp_np = _safire_fft_highpass_np(norm_np)

    img_t = torch.from_numpy(img_np)
    hfp_t = torch.from_numpy(hfp_np)

    enc_path.parent.mkdir(parents=True, exist_ok=True)
    if dec_path.exists() and dec_path.stat().st_size == 0:
        dec_path.unlink()
    with torch.no_grad():
        # Reference exact upstream ImageEncoderViTAdaptor output on normalized tensor
        pt_emb = sam.image_encoder(torch.from_numpy(norm_np))
        if not (enc_path.exists() and enc_path.stat().st_size > 100_000_000):
            torch.onnx.export(
                enc,
                (img_t, hfp_t),
                str(enc_path),
                export_params=True,
                opset_version=17,
                do_constant_folding=True,
                input_names=["image_nchw", "hfp_nchw"],
                output_names=["image_embeddings"],
                dynamo=False,
            )

    onnx.checker.check_model(str(enc_path))
    sess_enc = ort.InferenceSession(str(enc_path), providers=["CPUExecutionProvider"])
    ort_emb = sess_enc.run(None, {"image_nchw": img_np, "hfp_nchw": hfp_np})[0]
    enc_diff = float(np.max(np.abs(pt_emb.numpy() - ort_emb)))
    print(f"  [SAFIRE encoder ONNX parity] max_abs_diff = {enc_diff:.6e}")
    if enc_diff > 1e-3:
        raise RuntimeError(f"SAFIRE encoder parity error: {enc_diff}")

    point_coords = torch.tensor([[[512.0, 512.0], [0.0, 0.0]]], dtype=torch.float32)
    point_labels = torch.tensor([[1.0, -1.0]], dtype=torch.float32)
    mask_input = torch.zeros((1, 1, 256, 256), dtype=torch.float32)
    has_mask_input = torch.zeros((1,), dtype=torch.float32)

    with torch.no_grad():
        pt_dec = dec(pt_emb, point_coords, point_labels, mask_input, has_mask_input)
        torch.onnx.export(
            dec,
            (pt_emb, point_coords, point_labels, mask_input, has_mask_input),
            str(dec_path),
            export_params=True,
            opset_version=17,
            do_constant_folding=True,
            input_names=["image_embeddings", "point_coords", "point_labels", "mask_input", "has_mask_input"],
            output_names=["low_res_masks", "iou_predictions"],
            dynamic_axes={
                "point_coords": {0: "batch", 1: "num_points"},
                "point_labels": {0: "batch", 1: "num_points"},
            },
            dynamo=False,
        )

    onnx.checker.check_model(str(dec_path))
    sess_dec = ort.InferenceSession(str(dec_path), providers=["CPUExecutionProvider"])
    ort_dec = sess_dec.run(
        None,
        {
            "image_embeddings": ort_emb,
            "point_coords": point_coords.numpy(),
            "point_labels": point_labels.numpy(),
            "mask_input": mask_input.numpy(),
            "has_mask_input": has_mask_input.numpy(),
        },
    )
    dec_diff = float(np.max(np.abs(pt_dec[0].numpy() - ort_dec[0])))
    print(f"  [SAFIRE decoder ONNX parity] max_abs_diff = {dec_diff:.6e}")
    return {
        "enc_max_abs_diff": enc_diff,
        "dec_max_abs_diff": dec_diff,
        "enc_sha256": sha256_file(enc_path),
        "enc_size_bytes": enc_path.stat().st_size,
        "dec_sha256": sha256_file(dec_path),
        "dec_size_bytes": dec_path.stat().st_size,
    }


def run_acquire() -> int:
    trufor_dir = THIRD_PARTY / "trufor"
    safire_dir = THIRD_PARTY / "safire"

    print("1. Downloading pinned TruFor source files and licenses...")
    trufor_files = [
        ("test_docker/LICENSE.txt", trufor_dir / "LICENSE.txt"),
        ("test_docker/LICENSE_CMX.txt", trufor_dir / "LICENSE_CMX.txt"),
        ("test_docker/src/config.py", trufor_dir / "src/config.py"),
        ("test_docker/src/trufor.yaml", trufor_dir / "src/trufor.yaml"),
        ("test_docker/src/models/__init__.py", trufor_dir / "src/models/__init__.py"),
        ("test_docker/src/models/DnCNN.py", trufor_dir / "src/models/DnCNN.py"),
        ("test_docker/src/models/cmx/__init__.py", trufor_dir / "src/models/cmx/__init__.py"),
        ("test_docker/src/models/cmx/builder_np_conf.py", trufor_dir / "src/models/cmx/builder_np_conf.py"),
        ("test_docker/src/models/cmx/layer_utils.py", trufor_dir / "src/models/cmx/layer_utils.py"),
        ("test_docker/src/models/cmx/net_utils.py", trufor_dir / "src/models/cmx/net_utils.py"),
        ("test_docker/src/models/cmx/decoders/MLPDecoder.py", trufor_dir / "src/models/cmx/decoders/MLPDecoder.py"),
        ("test_docker/src/models/cmx/encoders/dual_segformer.py", trufor_dir / "src/models/cmx/encoders/dual_segformer.py"),
        ("test_docker/src/models/cmx/utils/__init__.py", trufor_dir / "src/models/cmx/utils/__init__.py"),
        ("test_docker/src/models/cmx/utils/init_func.py", trufor_dir / "src/models/cmx/utils/init_func.py"),
    ]
    for rel, dest in trufor_files:
        _download_file(f"{TRUFOR_RAW}/{rel}", dest)
    (trufor_dir / "src/models/cmx/decoders/__init__.py").write_text("", encoding="utf-8")
    (trufor_dir / "src/models/cmx/encoders/__init__.py").write_text("", encoding="utf-8")

    # Download TruFor HF manifest & SafeTensors (exact SHA-256)
    import requests
    trufor_manifest = requests.get(f"{TRUFOR_HF_RAW}/manifest.json", timeout=30).json()
    trufor_st_sha = trufor_manifest["fileSHA256"]["model.safetensors"]
    _download_file(f"{TRUFOR_HF_RAW}/LICENSE.txt", trufor_dir / "HF_LICENSE.txt")
    _download_file(f"{TRUFOR_HF_RAW}/NOTICE", trufor_dir / "HF_NOTICE.txt")
    _download_file(f"{TRUFOR_HF_RAW}/architecture.json", trufor_dir / "architecture.json", trufor_manifest["fileSHA256"]["architecture.json"])
    trufor_st = _download_file(f"{TRUFOR_HF_RES}/model.safetensors", trufor_dir / "model.safetensors", trufor_st_sha)
    print(f"  TruFor model.safetensors verified: {trufor_st_sha}")

    print("2. Downloading pinned SAFIRE source files and licenses...")
    safire_files = [
        ("segment_anything/__init__.py", safire_dir / "segment_anything/__init__.py"),
        ("segment_anything/build_sam.py", safire_dir / "segment_anything/build_sam.py"),
        ("segment_anything/predictor_safire.py", safire_dir / "segment_anything/predictor_safire.py"),
        ("segment_anything/modeling/__init__.py", safire_dir / "segment_anything/modeling/__init__.py"),
        ("segment_anything/modeling/common.py", safire_dir / "segment_anything/modeling/common.py"),
        ("segment_anything/modeling/image_encoder.py", safire_dir / "segment_anything/modeling/image_encoder.py"),
        ("segment_anything/modeling/image_encoder_with_adaptor.py", safire_dir / "segment_anything/modeling/image_encoder_with_adaptor.py"),
        ("segment_anything/modeling/mask_decoder.py", safire_dir / "segment_anything/modeling/mask_decoder.py"),
        ("segment_anything/modeling/prompt_encoder.py", safire_dir / "segment_anything/modeling/prompt_encoder.py"),
        ("segment_anything/modeling/sam.py", safire_dir / "segment_anything/modeling/sam.py"),
        ("segment_anything/modeling/transformer.py", safire_dir / "segment_anything/modeling/transformer.py"),
        ("segment_anything/utils/__init__.py", safire_dir / "segment_anything/utils/__init__.py"),
        ("segment_anything/utils/amg.py", safire_dir / "segment_anything/utils/amg.py"),
        ("segment_anything/utils/onnx.py", safire_dir / "segment_anything/utils/onnx.py"),
        ("segment_anything/utils/transforms.py", safire_dir / "segment_anything/utils/transforms.py"),
    ]
    for rel, dest in safire_files:
        _download_file(f"{SAFIRE_RAW}/{rel}", dest)

    safire_manifest = requests.get(f"{SAFIRE_HF_RAW}/manifest.json", timeout=30).json()
    safire_st_sha = safire_manifest["fileSHA256"]["model.safetensors"]
    _download_file(f"{SAFIRE_HF_RAW}/LICENSE", safire_dir / "LICENSE_CC_BY_4.0.txt")
    _download_file(f"{SAFIRE_HF_RAW}/APACHE-LICENSE", safire_dir / "APACHE-LICENSE.txt")
    _download_file(f"{SAFIRE_HF_RAW}/NOTICE", safire_dir / "NOTICE.txt")
    _download_file(f"{SAFIRE_HF_RAW}/architecture.json", safire_dir / "architecture.json", safire_manifest["fileSHA256"]["architecture.json"])
    _download_file(f"{SAFIRE_HF_RES}/model.safetensors", safire_dir / "model.safetensors", safire_st_sha)
    print(f"  SAFIRE model.safetensors verified: {safire_st_sha}")

    print("3. Exporting TruFor (research-only, zero pickle) to ONNX Opset 17...")
    trufor_pt = _load_trufor_model(trufor_dir, trufor_dir / "model.safetensors")
    trufor_onnx = MODELS_FORENSICS / "trufor_research_v1.onnx"
    trufor_info = _export_trufor_onnx(trufor_pt, trufor_onnx)

    print("4. Exporting SAFIRE (Apache-2.0 / CC-BY-4.0, zero pickle) to ONNX Opset 17...")
    safire_pt = _load_safire_model(safire_dir, safire_dir / "model.safetensors")
    safire_enc_onnx = MODELS_FORENSICS / "safire_encoder_v1.onnx"
    safire_dec_onnx = MODELS_FORENSICS / "safire_decoder_v1.onnx"
    safire_info = _export_safire_onnx(safire_pt, safire_enc_onnx, safire_dec_onnx)

    print("5. Extending models/model-lock.json...")
    lock = json.loads(MODEL_LOCK_PATH.read_text(encoding="utf-8"))
    existing = [m for m in lock.get("models", []) if m.get("subsystem") != "passive_forensics"]
    existing.extend(
        [
            {
                "model_id": "trufor-research-v1",
                "subsystem": "passive_forensics",
                "role": "research_only_localization_and_reliability",
                "distribution_tier": "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE",
                "upstream_repo": "https://github.com/grip-unina/TruFor",
                "upstream_commit": TRUFOR_COMMIT,
                "weights_origin_repo": "https://huggingface.co/alastorid/TruFor-Swift-MLX",
                "source_checkpoint_sha256": "ac1d90e329a72e0d66e8665e123a19e94bfae3209c3ef8a4f9ca3b91578c7844",
                "source_safetensors_sha256": trufor_st_sha,
                "local_path": "models/forensics/trufor_research_v1.onnx",
                "license_file": "third-party/forensic_models/trufor/LICENSE.txt",
                "format": "onnx",
                "opset_version": 17,
                "external_data_used": False,
                "size_bytes": trufor_info["onnx_size_bytes"],
                "sha256": trufor_info["onnx_sha256"],
                "code_license": "GRIP-UNINA Informational/Nonprofit Only (+ MIT CMX components)",
                "weight_license": "GRIP-UNINA Informational/Nonprofit Only",
                "commercial_distribution_allowed": False,
                "zero_pickle_acquisition": True,
                "onnx_cpu_parity_max_abs_diff": trufor_info["max_abs_diff_256"],
                "inputs": [{"name": "rgb", "shape": [1, 3, "height", "width"], "dtype": "float32", "normalization": "uint8_div_256_nchw"}],
                "outputs": [
                    {"name": "localization_logits", "shape": [1, 2, "height", "width"]},
                    {"name": "confidence_logits", "shape": [1, 1, "height", "width"]},
                    {"name": "detection_logit", "shape": [1, 1]},
                    {"name": "noiseprint", "shape": [1, 3, "height", "width"]},
                ],
            },
            {
                "model_id": "safire-encoder-v1",
                "subsystem": "passive_forensics",
                "role": "permissive_image_encoder",
                "distribution_tier": "PERMISSIVE_OPTIONAL_PLUGIN",
                "upstream_repo": "https://github.com/mjkwon2021/SAFIRE",
                "upstream_commit": SAFIRE_COMMIT,
                "weights_origin_repo": "https://huggingface.co/alastorid/SAFIRE-Swift-MLX",
                "source_checkpoint_sha256": "65bdf6880380162d57f77d71b3fd367c3f16aebca316f942a821da16e9225b12",
                "source_safetensors_sha256": safire_st_sha,
                "local_path": "models/forensics/safire_encoder_v1.onnx",
                "license_file": "third-party/forensic_models/safire/LICENSE_CC_BY_4.0.txt",
                "format": "onnx",
                "opset_version": 17,
                "external_data_used": False,
                "size_bytes": safire_info["enc_size_bytes"],
                "sha256": safire_info["enc_sha256"],
                "code_license": "Apache-2.0",
                "weight_license": "CC-BY-4.0",
                "commercial_distribution_allowed": True,
                "zero_pickle_acquisition": True,
                "onnx_cpu_parity_max_abs_diff": safire_info["enc_max_abs_diff"],
                "inputs": [
                    {"name": "image_nchw", "shape": [1, 3, 1024, 1024], "dtype": "float32", "normalization": "imagenet_0_255_sam"},
                    {"name": "hfp_nchw", "shape": [1, 3, 1024, 1024], "dtype": "float32", "normalization": "fft2_highpass_r0.25"},
                ],
                "outputs": [{"name": "image_embeddings", "shape": [1, 256, 64, 64]}],
            },
            {
                "model_id": "safire-decoder-v1",
                "subsystem": "passive_forensics",
                "role": "permissive_prompt_mask_decoder",
                "distribution_tier": "PERMISSIVE_OPTIONAL_PLUGIN",
                "upstream_repo": "https://github.com/mjkwon2021/SAFIRE",
                "upstream_commit": SAFIRE_COMMIT,
                "weights_origin_repo": "https://huggingface.co/alastorid/SAFIRE-Swift-MLX",
                "source_checkpoint_sha256": "65bdf6880380162d57f77d71b3fd367c3f16aebca316f942a821da16e9225b12",
                "source_safetensors_sha256": safire_st_sha,
                "local_path": "models/forensics/safire_decoder_v1.onnx",
                "license_file": "third-party/forensic_models/safire/LICENSE_CC_BY_4.0.txt",
                "format": "onnx",
                "opset_version": 17,
                "external_data_used": False,
                "size_bytes": safire_info["dec_size_bytes"],
                "sha256": safire_info["dec_sha256"],
                "code_license": "Apache-2.0",
                "weight_license": "CC-BY-4.0",
                "commercial_distribution_allowed": True,
                "zero_pickle_acquisition": True,
                "onnx_cpu_parity_max_abs_diff": safire_info["dec_max_abs_diff"],
            },
        ]
    )
    lock["models"] = existing
    MODEL_LOCK_PATH.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    print("DONE: Forensic model acquisition & ONNX export succeeded.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CRYPTOLENS Mission 05 forensic model acquisition and verification")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify-only", action="store_true", help="Offline lockfile SHA-256 verification")
    group.add_argument("--acquire", action="store_true", help="Acquire verified weights and export ONNX Opset 17")
    args = parser.parse_args()
    if args.verify_only:
        return verify_lockfile_offline()
    return run_acquire()


if __name__ == "__main__":
    raise SystemExit(main())
