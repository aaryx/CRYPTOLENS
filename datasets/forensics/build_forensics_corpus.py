"""CRYPTOLENS Mission 05 Development & Calibration Forensics Corpus Builder (`M05-T04`).

Constructs an authorized, reproducible, strictly source-cluster-split corpus using:
- Offline public-domain / CC0 optical camera captures bundled in `scikit-image` (`skimage.data`),
  explicitly deduplicating aliases (`cat` == `chelsea`).
- Deterministic camera-ISP procedural scenes (`proc_isp_00..03`) clearly labeled as procedural.
- Separate `fully_synthetic` whole-image evaluation category (`mask_file=None` per Rule:
  never infer pixel-level tampering masks solely because an image is 100% AI/synthetically generated).

Source splits (`dev_cal` vs `pilot_eval`) share ZERO `source_id` and ZERO `sha256` digests,
and remain strictly disjoint from `datasets/pilot` and future Mission 07 powered sets.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image, ImageEnhance, ImageFilter
from skimage import data

ROOT = Path(__file__).resolve().parent
ASSETS_DIR = ROOT / "assets"
MASKS_DIR = ROOT / "masks"
MANIFEST_PATH = ROOT / "manifest.json"


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _save_png(arr: np.ndarray, path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    Image.fromarray(arr.astype(np.uint8)).save(buf, format="PNG")
    raw = buf.getvalue()
    path.write_bytes(raw)
    return _sha256_bytes(raw)


def _save_jpeg(arr: np.ndarray, path: Path, quality: int) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    Image.fromarray(arr.astype(np.uint8)).save(buf, format="JPEG", quality=quality)
    raw = buf.getvalue()
    path.write_bytes(raw)
    return _sha256_bytes(raw)


def _save_mask(mask: np.ndarray, path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    Image.fromarray(mask.astype(np.uint8), mode="L").save(buf, format="PNG")
    raw = buf.getvalue()
    path.write_bytes(raw)
    return _sha256_bytes(raw)


def _center_crop_resize(arr: np.ndarray, size: int = 384) -> np.ndarray:
    im = Image.fromarray(arr).convert("RGB")
    w, h = im.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    cropped = im.crop((left, top, left + side, top + side))
    return np.asarray(cropped.resize((size, size), Image.BICUBIC), dtype=np.uint8)


def _procedural_scene(seed: int, size: int = 384) -> np.ndarray:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:size, 0:size]
    base = np.zeros((size, size, 3), dtype=np.float32)
    base[:, :, 0] = 112 + 52 * np.sin(xx / (14.0 + (seed % 7))) + rng.normal(0, 7.5, (size, size))
    base[:, :, 1] = 124 + 46 * np.cos(yy / (16.0 + (seed % 5))) + rng.normal(0, 7.0, (size, size))
    base[:, :, 2] = 108 + 42 * np.sin((xx + yy) / 23.0) + rng.normal(0, 7.5, (size, size))
    # Add geometric structured patches to provide edge and texture gradients
    base[48:144, 64:192, 0] += 35.0
    base[180:290, 210:330, 2] += 40.0
    return np.clip(base, 0, 255).astype(np.uint8)


def _recompress_jpeg_patch(arr: np.ndarray, q: int) -> np.ndarray:
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, format="JPEG", quality=q)
    return np.asarray(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"), dtype=np.uint8)


def build_corpus() -> dict[str, Any]:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    MASKS_DIR.mkdir(parents=True, exist_ok=True)

    # Strictly disjoint source clusters: 4 real photographic captures + 2 procedural ISP per split
    # Excluded `data.cat()` explicitly because it is a near/exact alias of `data.chelsea()`.
    sources: list[dict[str, Any]] = [
        {"source_id": "fsrc_00_astronaut", "split": "calibration", "origin": "skimage.data.astronaut", "license": "PublicDomain-NASA", "is_synthetic": False, "arr": _center_crop_resize(data.astronaut())},
        {"source_id": "fsrc_01_coffee", "split": "calibration", "origin": "skimage.data.coffee", "license": "CC0-1.0", "is_synthetic": False, "arr": _center_crop_resize(data.coffee())},
        {"source_id": "fsrc_02_hubble", "split": "calibration", "origin": "skimage.data.hubble_deep_field", "license": "PublicDomain-NASA", "is_synthetic": False, "arr": _center_crop_resize(data.hubble_deep_field())},
        {"source_id": "fsrc_03_retina", "split": "calibration", "origin": "skimage.data.retina", "license": "PublicDomain-Research", "is_synthetic": False, "arr": _center_crop_resize(data.retina())},
        {"source_id": "fsrc_04_isp_cal_a", "split": "calibration", "origin": "procedural_isp_seed_5001", "license": "CC0-1.0", "is_synthetic": True, "arr": _procedural_scene(5001)},
        {"source_id": "fsrc_05_isp_cal_b", "split": "calibration", "origin": "procedural_isp_seed_5002", "license": "CC0-1.0", "is_synthetic": True, "arr": _procedural_scene(5002)},
        {"source_id": "fsrc_06_chelsea", "split": "pilot_eval", "origin": "skimage.data.chelsea", "license": "CC0-1.0", "is_synthetic": False, "arr": _center_crop_resize(data.chelsea())},
        {"source_id": "fsrc_07_rocket", "split": "pilot_eval", "origin": "skimage.data.rocket", "license": "PublicDomain-NASA", "is_synthetic": False, "arr": _center_crop_resize(data.rocket())},
        {"source_id": "fsrc_08_ihc", "split": "pilot_eval", "origin": "skimage.data.immunohistochemistry", "license": "CC0-1.0", "is_synthetic": False, "arr": _center_crop_resize(data.immunohistochemistry())},
        {"source_id": "fsrc_09_motorcycle", "split": "pilot_eval", "origin": "skimage.data.stereo_motorcycle_left", "license": "Middlebury-Research-CC", "is_synthetic": False, "arr": _center_crop_resize(data.stereo_motorcycle()[0])},
        {"source_id": "fsrc_10_isp_eval_a", "split": "pilot_eval", "origin": "procedural_isp_seed_5003", "license": "CC0-1.0", "is_synthetic": True, "arr": _procedural_scene(5003)},
        {"source_id": "fsrc_11_isp_eval_b", "split": "pilot_eval", "origin": "procedural_isp_seed_5004", "license": "CC0-1.0", "is_synthetic": True, "arr": _procedural_scene(5004)},
    ]

    # Prebuild disjoint external donor patches (same split only!) for splicing / object insertion
    donor_by_split = {
        "calibration": _recompress_jpeg_patch(_procedural_scene(7701, 384), 60),
        "pilot_eval": _recompress_jpeg_patch(_procedural_scene(7702, 384), 60),
    }

    records: list[dict[str, Any]] = []
    seen_sha: set[str] = set()
    split_sources: dict[str, set[str]] = {"calibration": set(), "pilot_eval": set()}

    for idx, src in enumerate(sources):
        sid = src["source_id"]
        split = src["split"]
        base_arr = src["arr"]
        split_sources[split].add(sid)
        donor = donor_by_split[split]

        def add_rec(
            suffix: str,
            ext: str,
            arr_out: np.ndarray,
            cat: str,
            transform_desc: str,
            mask_arr: np.ndarray | None = None,
            mask_origin: str = "NONE_AUTHENTIC_OR_BENIGN",
            gen: str = "none",
            q_jpeg: int | None = None,
        ) -> None:
            aid = f"{sid}_{suffix}"
            f_rel = f"assets/{aid}.{ext}"
            f_path = ROOT / f_rel
            sha = _save_jpeg(arr_out, f_path, q_jpeg) if q_jpeg is not None else _save_png(arr_out, f_path)
            m_rel = None
            m_sha = None
            if mask_arr is not None:
                m_rel = f"masks/{aid}_mask.png"
                m_sha = _save_mask(mask_arr, ROOT / m_rel)
            assert sha not in seen_sha, f"Duplicate asset digest for {aid}"
            seen_sha.add(sha)
            records.append(
                {
                    "asset_id": aid,
                    "source_id": sid,
                    "split": split,
                    "dataset_origin": src["origin"],
                    "ground_truth_category": cat,
                    "transformation_lineage": transform_desc,
                    "manipulation_generator": gen,
                    "mask_file": m_rel,
                    "mask_sha256": m_sha,
                    "mask_origin": mask_origin,
                    "file": f_rel,
                    "sha256": sha,
                    "training_overlap_risk": "unknown_public_skimage_or_zero_procedural",
                    "license": src["license"],
                    "is_synthetic_source": src["is_synthetic"],
                    "exclusions": "None",
                }
            )

        # 1. Authentic clean
        add_rec("authentic", "png", base_arr, "authentic", "canonical_crop_384x384_png")

        # 2. Benign JPEG recompression (Q82)
        add_rec("benign_jpeg82", "jpg", base_arr, "benign_edit_jpeg", "jpeg_q82_recompression", q_jpeg=82)

        # 3. Benign brightness + crop/resize (88% center crop restored)
        pil_im = Image.fromarray(base_arr)
        w, h = pil_im.size
        c_box = (24, 24, w - 24, h - 24)
        benign_geom = np.asarray(
            ImageEnhance.Brightness(pil_im.crop(c_box).resize((w, h), Image.BILINEAR)).enhance(1.08),
            dtype=np.uint8,
        )
        add_rec("benign_crop_bright", "png", benign_geom, "benign_edit_geometry", "center_crop_resize_plus_brightness_1.08")

        # 4. Copy-move manipulation (shifted non-overlapping region)
        cm = base_arr.copy()
        cm[220:300, 230:310] = cm[40:120, 40:120]
        m_cm = np.zeros((384, 384), dtype=np.uint8)
        m_cm[220:300, 230:310] = 255
        add_rec("copymove", "png", cm, "copy_move", "block_copy_move_80x80", mask_arr=m_cm, mask_origin="EXACT_BINARY_MANIPULATION_MASK", gen="numpy_region_copy")

        # 5. Image splicing (different Q60 donor texture injected -> JPEG compression mismatch)
        sp = base_arr.copy()
        sp[90:190, 120:220] = donor[90:190, 120:220]
        m_sp = np.zeros((384, 384), dtype=np.uint8)
        m_sp[90:190, 120:220] = 255
        add_rec("splice_q60", "jpg", sp, "splicing", "disjoint_q60_donor_splice_plus_q92_save", mask_arr=m_sp, mask_origin="EXACT_BINARY_MANIPULATION_MASK", gen="cross_quality_splice", q_jpeg=92)

        # 6. Object insertion (high-contrast synthetic object badge blended smoothly)
        ins = base_arr.copy()
        rng = np.random.default_rng(9000 + idx)
        patch = np.clip(rng.normal(185, 22, (64, 64, 3)), 0, 255).astype(np.uint8)
        ins[60:124, 240:304] = patch
        m_ins = np.zeros((384, 384), dtype=np.uint8)
        m_ins[60:124, 240:304] = 255
        add_rec("object_insert", "png", ins, "object_insertion", "foreign_noise_object_insert_64x64", mask_arr=m_ins, mask_origin="EXACT_BINARY_MANIPULATION_MASK", gen="local_patch_insertion")

        # 7. Object removal & OpenCV Telea inpainting
        inp = base_arr.copy()
        m_inp = np.zeros((384, 384), dtype=np.uint8)
        m_inp[150:220, 70:150] = 255
        inp_res = cv2.inpaint(inp, m_inp, 5, cv2.INPAINT_TELEA)
        add_rec("inpaint_telea", "png", inp_res, "inpainting_removal", "opencv_telea_inpaint_70x80", mask_arr=m_inp, mask_origin="EXACT_BINARY_MANIPULATION_MASK", gen="cv2_inpaint_telea")

        # 8. Controlled Poisson seamless generative-style edit
        pois_src = np.clip(donor[100:180, 100:180], 0, 255).astype(np.uint8)
        pois_mask = np.full((80, 80), 255, dtype=np.uint8)
        pois = cv2.seamlessClone(pois_src, base_arr.copy(), pois_mask, (200, 260), cv2.NORMAL_CLONE)
        m_pois = np.zeros((384, 384), dtype=np.uint8)
        m_pois[220:300, 160:240] = 255
        add_rec("controlled_blend", "png", pois, "controlled_generative_style_edit", "poisson_seamless_clone_80x80", mask_arr=m_pois, mask_origin="EXACT_BINARY_MANIPULATION_MASK", gen="cv2_seamless_clone")

    # Separate fully_synthetic whole-image category (zero pixel tamper mask inferred!)
    for s_idx, (syn_sid, sp_name, seed_val) in enumerate([
        ("fsyn_00_cal", "calibration", 8101),
        ("fsyn_01_cal", "calibration", 8102),
        ("fsyn_02_eval", "pilot_eval", 8103),
        ("fsyn_03_eval", "pilot_eval", 8104),
    ]):
        split_sources[sp_name].add(syn_sid)
        syn_arr = _procedural_scene(seed_val, 384)
        aid = f"{syn_sid}_whole_synthetic"
        f_rel = f"assets/{aid}.png"
        sha = _save_png(syn_arr, ROOT / f_rel)
        assert sha not in seen_sha
        seen_sha.add(sha)
        records.append(
            {
                "asset_id": aid,
                "source_id": syn_sid,
                "split": sp_name,
                "dataset_origin": f"procedural_whole_synthetic_seed_{seed_val}",
                "ground_truth_category": "fully_synthetic",
                "transformation_lineage": "whole_image_procedural_synthesis",
                "manipulation_generator": "deterministic_procedural_generator",
                "mask_file": None,
                "mask_sha256": None,
                "mask_origin": "NOT_APPLICABLE_WHOLE_SYNTHETIC",
                "file": f_rel,
                "sha256": sha,
                "training_overlap_risk": "zero_novel_seed",
                "license": "CC0-1.0",
                "is_synthetic_source": True,
                "exclusions": "Never infer pixel-level localization ground truth from whole-image synthetic label (M05-T04).",
            }
        )

    assert len(split_sources["calibration"] & split_sources["pilot_eval"]) == 0, "Source split leakage detected!"

    manifest = {
        "schema_version": "cryptolens.forensics_corpus.v1",
        "corpus_name": "cryptolens-spectra-forensics-dev-pilot-v1",
        "purpose": "M05 development, calibration, and pilot benchmark only. Strictly disjoint from M07 final evaluation.",
        "source_count": len(sources) + 4,
        "total_assets": len(records),
        "split_counts": {
            "calibration": sum(1 for r in records if r["split"] == "calibration"),
            "pilot_eval": sum(1 for r in records if r["split"] == "pilot_eval"),
        },
        "leakage_check": "PASS (0 shared source_id, 0 shared sha256, cat/chelsea alias excluded)",
        "deduplication_exclusions": ["skimage.data.cat (exact alias of data.chelsea)"],
        "records": records,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    m = build_corpus()
    print(json.dumps({k: v for k, v in m.items() if k != "records"}, indent=2))
