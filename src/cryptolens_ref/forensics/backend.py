"""Offline ONNX inference backend with SHA-256 lock verification, path confinement, and NaN/Inf guards."""

from __future__ import annotations

import gc
import hashlib
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from .preprocessing import (
    AlignedSpatialMap,
    CanonicalForensicImage,
    ModelLayoutPlan,
    map_output_to_oriented,
    prepare_model_layout,
)


ROOT_DIR = Path(__file__).resolve().parents[3]
DEFAULT_LOCK_PATH = ROOT_DIR / "models" / "model-lock.json"


class OfflineModelLockError(Exception):
    """Fail-closed model governance, licensing, or artifact integrity error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ForensicInferenceError(Exception):
    """Runtime inference error (OOM, non-finite tensor, shape mismatch, ORT fault)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class RawLearnedForensicOutputs:
    model_id: str
    model_version: str
    distribution_tier: str
    image_raw_score: float | None
    anomaly_map: np.ndarray
    reliability_map: np.ndarray | None
    has_learned_reliability: bool
    native_output_shape: tuple[int, int]
    upsampled_for_alignment: bool
    artifact_hashes: dict[str, str]
    noiseprint_map: np.ndarray | None = None
    extra_metrics: dict[str, Any] = field(default_factory=dict)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sigmoid(x: np.ndarray | float) -> np.ndarray | float:
    arr = np.asarray(x, dtype=np.float64)
    pos = arr >= 0
    neg = ~pos
    res = np.empty_like(arr, dtype=np.float64)
    res[pos] = 1.0 / (1.0 + np.exp(-arr[pos]))
    exp_x = np.exp(arr[neg])
    res[neg] = exp_x / (1.0 + exp_x)
    if np.ndim(x) == 0:
        return float(res)
    return res.astype(np.float32)


def _softmax_two_class(logits: np.ndarray) -> np.ndarray:
    """Compute class-1 (tamper) probability cleanly from [2, H, W] float logits."""
    if logits.ndim != 3 or logits.shape[0] != 2:
        raise ForensicInferenceError("INVALID_OUTPUT_SHAPE", f"Expected [2, H, W] logits, got {logits.shape}")
    diff = logits[1].astype(np.float64) - logits[0].astype(np.float64)
    return np.asarray(_sigmoid(diff), dtype=np.float32)


def _ensure_finite(name: str, arr: np.ndarray) -> None:
    if not np.all(np.isfinite(arr)):
        raise ForensicInferenceError(
            "NON_FINITE_TENSOR_OUTPUT",
            f"Model output '{name}' contains NaN or Inf values",
        )


def _farthest_first_2means_cosine(feat_hwc: np.ndarray, max_iters: int = 20) -> tuple[np.ndarray, float]:
    """Deterministic farthest-first 2-means cosine clustering over flattened patch embeddings [N, D]."""
    h, w, c = feat_hwc.shape
    vecs = feat_hwc.reshape(-1, c).astype(np.float64)
    norms = np.linalg.norm(vecs, axis=1, keepdims=True)
    norms = np.maximum(norms, 1e-12)
    unit = vecs / norms

    # Anchor 0: deterministic norm-median or index with smallest mean similarity to global centroid
    global_dir = unit.mean(axis=0)
    g_norm = np.linalg.norm(global_dir)
    if g_norm > 1e-12:
        global_dir = global_dir / g_norm
    seed_sims = unit @ global_dir
    c0_idx = int(np.argmin(seed_sims))
    c0 = unit[c0_idx].copy()

    # Anchor 1: farthest in cosine distance from c0
    sims0 = unit @ c0
    c1_idx = int(np.argmin(sims0))
    c1 = unit[c1_idx].copy()

    assign = np.zeros(unit.shape[0], dtype=np.int32)
    for _ in range(max_iters):
        s0 = unit @ c0
        s1 = unit @ c1
        new_assign = (s1 > s0).astype(np.int32)
        if np.array_equal(new_assign, assign):
            break
        assign = new_assign
        for k, prev in ((0, c0), (1, c1)):
            mask = assign == k
            if np.any(mask):
                m = unit[mask].mean(axis=0)
                mn = np.linalg.norm(m)
                if mn > 1e-12:
                    if k == 0:
                        c0 = m / mn
                    else:
                        c1 = m / mn

    # Continuous separation margin mapped to [0, 1] minority anomaly likelihood
    s0 = unit @ c0
    s1 = unit @ c1
    cos_sep = float(1.0 - np.clip(float(c0 @ c1), -1.0, 1.0)) / 2.0
    n0 = int(np.sum(assign == 0))
    n1 = int(np.sum(assign == 1))
    minority = 1 if n1 <= n0 else 0
    prob_minority = _sigmoid((s1 - s0 if minority == 1 else s0 - s1) * 4.0)
    prob_map = np.asarray(prob_minority, dtype=np.float32).reshape(h, w) * np.float32(np.clip(cos_sep * 2.5, 0.0, 1.0))
    return np.clip(prob_map, 0.0, 1.0), float(cos_sep)


class OfflineForensicOnnxBackend:
    """Strictly offline ONNX Runtime backend bound to SHA-256 locked entries in model-lock.json."""

    def __init__(
        self,
        *,
        project_root: Path | None = None,
        lock_path: Path | None = None,
        allow_research_models: bool = False,
        intra_op_threads: int = 4,
        enable_cpu_mem_arena: bool = False,
        enable_mem_pattern: bool = False,
        graph_optimization_level: str = "all",
    ) -> None:
        self.project_root = (project_root or ROOT_DIR).resolve()
        self.lock_path = (lock_path or (self.project_root / "models" / "model-lock.json")).resolve()
        self.allow_research_models = allow_research_models
        self.intra_op_threads = max(1, intra_op_threads)
        self.enable_cpu_mem_arena = bool(enable_cpu_mem_arena)
        self.enable_mem_pattern = bool(enable_mem_pattern)
        self.graph_optimization_level = str(graph_optimization_level)
        self._sessions: dict[str, Any] = {}
        self._entries: dict[str, dict[str, Any]] | None = None

    def unload_session(self, model_id: str) -> bool:
        """Drop cached ORT session for `model_id` and reclaim native buffers."""
        if model_id in self._sessions:
            del self._sessions[model_id]
            gc.collect()
            return True
        return False

    def unload_all(self) -> int:
        count = len(self._sessions)
        if count:
            self._sessions.clear()
            gc.collect()
        return count

    def _load_lock_entries(self) -> dict[str, dict[str, Any]]:
        if self._entries is not None:
            return self._entries
        if not self.lock_path.exists():
            raise OfflineModelLockError("MODEL_LOCK_MISSING", f"Missing lockfile: {self.lock_path}")
        import json

        data = json.loads(self.lock_path.read_text(encoding="utf-8"))
        out: dict[str, dict[str, Any]] = {}
        for entry in data.get("models", []):
            mid = entry.get("model_id")
            if mid:
                out[mid] = entry
        self._entries = out
        return out

    def verify_model_entry(self, model_id: str) -> tuple[dict[str, Any], Path]:
        entries = self._load_lock_entries()
        if model_id not in entries:
            raise OfflineModelLockError("MODEL_NOT_REGISTERED", f"Model {model_id!r} not in model-lock.json")
        entry = entries[model_id]
        tier = entry.get("distribution_tier", "")
        if tier == "RESEARCH_ONLY_EXCLUDED_FROM_OSS_CORE" and not self.allow_research_models:
            raise OfflineModelLockError(
                "RESEARCH_ONLY_LICENSE_BLOCKED",
                f"Model {model_id!r} is restricted to nonprofit/research use; pass allow_research_models=True explicitly.",
            )

        rel = entry.get("local_path", "")
        norm_rel = rel.replace("\\", "/") if isinstance(rel, str) else ""
        if not rel or norm_rel.startswith("/") or ":" in norm_rel or ".." in norm_rel.split("/") or Path(rel).is_absolute():
            raise OfflineModelLockError("MODEL_PATH_TRAVERSAL", f"Invalid model path {rel!r}")
        resolved = (self.project_root / rel).resolve()
        try:
            resolved.relative_to(self.project_root)
        except ValueError as exc:
            raise OfflineModelLockError("MODEL_PATH_TRAVERSAL", f"Model path escapes project root: {rel!r}") from exc

        raw_candidate = self.project_root / rel
        if raw_candidate.is_symlink() or resolved.is_symlink():
            raise OfflineModelLockError("MODEL_SYMLINK_REJECTED", f"Symlink model path rejected: {rel!r}")
        if not resolved.exists() or not resolved.is_file():
            raise OfflineModelLockError("MODEL_ARTIFACT_MISSING", f"Missing ONNX artifact: {rel}")

        if entry.get("external_data_used") is False:
            sidecar = Path(str(resolved) + ".data")
            if sidecar.exists():
                raise OfflineModelLockError("UNEXPECTED_EXTERNAL_DATA", f"Forbidden external data file exists: {sidecar.name}")

        expected_size = entry.get("size_bytes")
        actual_size = resolved.stat().st_size
        if actual_size > 1024 * 1024 * 1024:
            raise OfflineModelLockError("MODEL_SIZE_LIMIT", f"Model {model_id} size {actual_size} exceeds 1 GiB cap")
        if expected_size is not None and actual_size != int(expected_size):
            raise OfflineModelLockError(
                "MODEL_SIZE_MISMATCH",
                f"Model {model_id} size mismatch: expected {expected_size}, got {actual_size}",
            )

        actual_sha = _sha256_file(resolved)
        expected_sha = entry.get("sha256", "")
        if actual_sha != expected_sha:
            raise OfflineModelLockError(
                "MODEL_DIGEST_MISMATCH",
                f"Model {model_id} SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
            )
        return entry, resolved

    def _get_session(self, model_id: str) -> tuple[Any, dict[str, Any]]:
        entry, resolved = self.verify_model_entry(model_id)
        if model_id in self._sessions:
            return self._sessions[model_id], entry
        try:
            import onnxruntime as ort
        except Exception as exc:
            raise ForensicInferenceError("ONNXRUNTIME_UNAVAILABLE", f"Failed to import onnxruntime: {exc}") from exc

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = self.intra_op_threads
        opts.inter_op_num_threads = 1
        opts.enable_cpu_mem_arena = self.enable_cpu_mem_arena
        opts.enable_mem_pattern = self.enable_mem_pattern
        opt_map = {
            "disabled": ort.GraphOptimizationLevel.ORT_DISABLE_ALL,
            "basic": ort.GraphOptimizationLevel.ORT_ENABLE_BASIC,
            "extended": ort.GraphOptimizationLevel.ORT_ENABLE_EXTENDED,
            "all": ort.GraphOptimizationLevel.ORT_ENABLE_ALL,
        }
        opts.graph_optimization_level = opt_map.get(
            self.graph_optimization_level, ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        )
        opts.log_severity_level = 3
        try:
            sess = ort.InferenceSession(str(resolved), sess_options=opts, providers=["CPUExecutionProvider"])
        except Exception as exc:
            raise ForensicInferenceError("ONNX_SESSION_INIT_FAILED", f"Failed to initialize ONNX session: {exc}") from exc
        self._sessions[model_id] = sess
        return sess, entry

    def run_trufor(self, canon: CanonicalForensicImage, *, align: int = 8) -> RawLearnedForensicOutputs:
        """Execute TruFor ONNX (research-only tier) strictly on offline CPU provider."""
        h_o, w_o = canon.oriented_shape
        if min(h_o, w_o) < 32:
            raise ForensicInferenceError(
                "IMAGE_TOO_SMALL",
                f"TruFor requires oriented dimensions >= 32x32, got {h_o}x{w_o}",
            )
        sess, entry = self._get_session("trufor-research-v1")
        # Pad strictly to multiple of `align` (SegFormer stages divide by 32 cleanly, min 8/32; use align=32 for safety across scales)
        layout = prepare_model_layout(canon, mode="direct_multiple_pad", align=max(align, 32))
        rgb_u8 = layout.model_input_rgb
        inp = (rgb_u8.astype(np.float32) / 256.0).transpose(2, 0, 1)[None, :, :, :]
        inp = np.ascontiguousarray(inp, dtype=np.float32)

        try:
            outs = sess.run(None, {"rgb": inp})
        except Exception as exc:
            raise ForensicInferenceError("ONNX_RUNTIME_FAILED", f"TruFor inference failed: {exc}") from exc

        if len(outs) < 3:
            raise ForensicInferenceError("INVALID_OUTPUT_COUNT", f"Expected >= 3 TruFor outputs, got {len(outs)}")
        loc_logits, conf_logits, det_logit = outs[0], outs[1], outs[2]
        np_map = outs[3] if len(outs) >= 4 else None

        for name, arr in (("localization_logits", loc_logits), ("confidence_logits", conf_logits), ("detection_logit", det_logit)):
            _ensure_finite(name, np.asarray(arr))

        if loc_logits.ndim != 4 or loc_logits.shape[0] != 1 or loc_logits.shape[1] != 2:
            raise ForensicInferenceError("INVALID_OUTPUT_SHAPE", f"Unexpected localization_logits shape {loc_logits.shape}")
        if conf_logits.ndim != 4 or conf_logits.shape[0] != 1 or conf_logits.shape[1] != 1:
            raise ForensicInferenceError("INVALID_OUTPUT_SHAPE", f"Unexpected confidence_logits shape {conf_logits.shape}")

        raw_prob = _softmax_two_class(loc_logits[0])
        raw_conf = np.asarray(_sigmoid(conf_logits[0, 0]), dtype=np.float32)
        det_val = float(_sigmoid(float(np.asarray(det_logit).reshape(-1)[0])))
        if not math.isfinite(det_val):
            raise ForensicInferenceError("NON_FINITE_TENSOR_OUTPUT", "Non-finite detection score")

        aligned_prob: AlignedSpatialMap = map_output_to_oriented(raw_prob, layout, is_discrete=False)
        aligned_conf: AlignedSpatialMap = map_output_to_oriented(raw_conf, layout, is_discrete=False)
        aligned_np = None
        if np_map is not None and np.all(np.isfinite(np_map)):
            aligned_np = map_output_to_oriented(np.asarray(np_map[0, 0], dtype=np.float32), layout, is_discrete=False).map

        return RawLearnedForensicOutputs(
            model_id="trufor-research-v1",
            model_version=f"trufor-{entry['upstream_commit'][:8]}",
            distribution_tier=entry["distribution_tier"],
            image_raw_score=float(np.clip(det_val, 0.0, 1.0)),
            anomaly_map=np.clip(aligned_prob.map, 0.0, 1.0),
            reliability_map=np.clip(aligned_conf.map, 0.0, 1.0),
            has_learned_reliability=True,
            native_output_shape=aligned_prob.native_output_shape,
            upsampled_for_alignment=aligned_prob.upsampled_for_alignment,
            artifact_hashes={"model_onnx": f"sha256:{entry['sha256']}"},
            noiseprint_map=aligned_np,
            extra_metrics={"layout_mode": layout.mode, "padded_input_hw": layout.model_input_shape},
        )

    def run_trufor_tiled(
        self,
        canon: CanonicalForensicImage,
        *,
        tile_size: int = 512,
        stride: int = 384,
        align: int = 32,
    ) -> RawLearnedForensicOutputs:
        """Memory-bounded sliding-window overlapping tile inference fixing high-res peripheral blind spots (M08-T15)."""
        if tile_size < 128 or tile_size % 32 != 0:
            raise ForensicInferenceError("INVALID_TILE_CONFIG", "tile_size must be >=128 and divisible by 32")
        if stride <= 0 or stride > tile_size:
            raise ForensicInferenceError("INVALID_TILE_CONFIG", "stride must satisfy 0 < stride <= tile_size")

        h_o, w_o = canon.oriented_shape
        if min(h_o, w_o) < 32:
            raise ForensicInferenceError("IMAGE_TOO_SMALL", f"TruFor requires >= 32x32, got {h_o}x{w_o}")

        # Fall back directly when entire image fits within a single tile window
        if h_o <= tile_size and w_o <= tile_size:
            out = self.run_trufor(canon, align=align)
            return RawLearnedForensicOutputs(
                model_id=out.model_id,
                model_version=out.model_version,
                distribution_tier=out.distribution_tier,
                image_raw_score=out.image_raw_score,
                anomaly_map=out.anomaly_map,
                reliability_map=out.reliability_map,
                has_learned_reliability=out.has_learned_reliability,
                native_output_shape=out.native_output_shape,
                upsampled_for_alignment=out.upsampled_for_alignment,
                artifact_hashes=out.artifact_hashes,
                noiseprint_map=out.noiseprint_map,
                extra_metrics={**out.extra_metrics, "tiled": False, "tile_count": 1},
            )

        sess, entry = self._get_session("trufor-research-v1")
        rgb = canon.oriented_rgb

        def _tile_starts(total: int) -> list[int]:
            if total <= tile_size:
                return [0]
            pts = list(range(0, total - tile_size + 1, stride))
            if pts[-1] != total - tile_size:
                pts.append(total - tile_size)
            return pts

        ys = _tile_starts(h_o)
        xs = _tile_starts(w_o)

        prob_acc = np.zeros((h_o, w_o), dtype=np.float64)
        conf_acc = np.zeros((h_o, w_o), dtype=np.float64)
        weight_acc = np.zeros((h_o, w_o), dtype=np.float64)
        tile_scores: list[float] = []

        # Raised cosine feather window to attenuate stitch seams
        def _win_1d(length: int) -> np.ndarray:
            if length <= 1:
                return np.ones((length,), dtype=np.float64)
            t = np.linspace(0.0, math.pi, length, dtype=np.float64)
            return 0.55 + 0.45 * np.sin(t)

        for y0 in ys:
            y1 = min(h_o, y0 + tile_size)
            th = y1 - y0
            wy = _win_1d(th)[:, None]
            for x0 in xs:
                x1 = min(w_o, x0 + tile_size)
                tw = x1 - x0
                wx = _win_1d(tw)[None, :]
                patch = rgb[y0:y1, x0:x1, :]
                pad_b = (align - (th % align)) % align
                pad_r = (align - (tw % align)) % align
                if pad_b > 0 or pad_r > 0:
                    mode = "reflect" if th >= max(2, pad_b + 1) and tw >= max(2, pad_r + 1) else "edge"
                    patch_pad = np.pad(patch, ((0, pad_b), (0, pad_r), (0, 0)), mode=mode)
                else:
                    patch_pad = patch
                inp = np.ascontiguousarray(
                    (patch_pad.astype(np.float32) / 256.0).transpose(2, 0, 1)[None, :, :, :],
                    dtype=np.float32,
                )
                outs = sess.run(None, {"rgb": inp})
                loc_logits, conf_logits, det_logit = outs[0], outs[1], outs[2]
                for name, arr in (("localization_logits", loc_logits), ("confidence_logits", conf_logits), ("detection_logit", det_logit)):
                    _ensure_finite(name, np.asarray(arr))

                tile_prob_full = _softmax_two_class(loc_logits[0])
                tile_conf_full = np.asarray(_sigmoid(conf_logits[0, 0]), dtype=np.float32)
                tile_prob = tile_prob_full[:th, :tw]
                tile_conf = tile_conf_full[:th, :tw]
                t_score = float(_sigmoid(float(np.asarray(det_logit).reshape(-1)[0])))
                if math.isfinite(t_score):
                    tile_scores.append(t_score)

                w_tile = wy * wx
                prob_acc[y0:y1, x0:x1] += tile_prob.astype(np.float64) * w_tile
                conf_acc[y0:y1, x0:x1] += tile_conf.astype(np.float64) * w_tile
                weight_acc[y0:y1, x0:x1] += w_tile

        denom = np.maximum(weight_acc, 1e-8)
        final_prob = np.clip((prob_acc / denom).astype(np.float32), 0.0, 1.0)
        final_conf = np.clip((conf_acc / denom).astype(np.float32), 0.0, 1.0)
        img_score = float(np.clip(max(tile_scores) if tile_scores else 0.0, 0.0, 1.0))

        return RawLearnedForensicOutputs(
            model_id="trufor-research-v1",
            model_version=f"trufor-{entry['upstream_commit'][:8]}",
            distribution_tier=entry["distribution_tier"],
            image_raw_score=img_score,
            anomaly_map=final_prob,
            reliability_map=final_conf,
            has_learned_reliability=True,
            native_output_shape=(h_o, w_o),
            upsampled_for_alignment=False,
            artifact_hashes={"model_onnx": f"sha256:{entry['sha256']}"},
            extra_metrics={
                "tiled": True,
                "tile_size": tile_size,
                "stride": stride,
                "tile_count": len(tile_scores),
                "tile_scores": tile_scores,
                "max_tile_score": img_score,
            },
        )

    def run_safire_binary(self, canon: CanonicalForensicImage, *, grid_side: int = 8) -> RawLearnedForensicOutputs:
        """Execute SAFIRE ViT-B-Adaptor (Apache-2.0 / CC-BY-4.0) ONNX encoder + point-grid decoder."""
        h_o, w_o = canon.oriented_shape
        if min(h_o, w_o) < 32:
            raise ForensicInferenceError(
                "IMAGE_TOO_SMALL",
                f"SAFIRE requires oriented dimensions >= 32x32, got {h_o}x{w_o}",
            )
        sess_enc, entry_enc = self._get_session("safire-encoder-v1")
        sess_dec, entry_dec = self._get_session("safire-decoder-v1")

        layout = prepare_model_layout(canon, mode="aspect_letterbox", target_hw=(1024, 1024))
        inp = layout.model_input_rgb.astype(np.float32).transpose(2, 0, 1)[None, :, :, :]
        inp = np.ascontiguousarray(inp, dtype=np.float32)
        mean_np = np.array([123.675, 116.28, 103.53], dtype=np.float32).reshape(1, 3, 1, 1)
        std_np = np.array([58.395, 57.12, 57.375], dtype=np.float32).reshape(1, 3, 1, 1)
        norm_np = (inp - mean_np) / std_np
        line = int((1024 * 1024 * 0.25) ** 0.5 // 2)
        fft = np.fft.fftshift(np.fft.fft2(norm_np, axes=(-2, -1), norm="forward"), axes=(-2, -1))
        fft[:, :, 512 - line : 512 + line, 512 - line : 512 + line] = 0.0
        inv = np.fft.ifft2(np.fft.ifftshift(fft, axes=(-2, -1)), axes=(-2, -1), norm="forward").real
        hfp = np.ascontiguousarray(np.abs(inv), dtype=np.float32)

        try:
            emb = sess_enc.run(None, {"image_nchw": inp, "hfp_nchw": hfp})[0]
        except Exception as exc:
            raise ForensicInferenceError("ONNX_RUNTIME_FAILED", f"SAFIRE encoder inference failed: {exc}") from exc
        _ensure_finite("image_embeddings", emb)

        # Decode a deterministic grid of single-point prompts, plus cluster patch features (64x64x256)
        vh, vw = layout.valid_input_shape
        ys = np.linspace(vh / (grid_side + 1), vh * grid_side / (grid_side + 1), grid_side, dtype=np.float32)
        xs = np.linspace(vw / (grid_side + 1), vw * grid_side / (grid_side + 1), grid_side, dtype=np.float32)

        zero_mask = np.zeros((1, 1, 256, 256), dtype=np.float32)
        no_mask = np.zeros((1,), dtype=np.float32)

        vote_acc = np.zeros((256, 256), dtype=np.float32)
        best_iou = 0.0
        for y in ys:
            for x in xs:
                p_coords = np.array([[[x, y], [0.0, 0.0]]], dtype=np.float32)
                p_labels = np.array([[1.0, -1.0]], dtype=np.float32)
                low_res, iou_preds = sess_dec.run(
                    None,
                    {
                        "image_embeddings": emb,
                        "point_coords": p_coords,
                        "point_labels": p_labels,
                        "mask_input": zero_mask,
                        "has_mask_input": no_mask,
                    },
                )
                _ensure_finite("low_res_masks", low_res)
                # Mask token 0 matches SAM single-point output; check max predicted IoU across tokens
                best_idx = int(np.argmax(iou_preds[0])) if iou_preds.shape[-1] > 1 else 0
                iou_val = float(iou_preds[0, best_idx])
                best_iou = max(best_iou, iou_val)
                prob_lr = np.asarray(_sigmoid(low_res[0, best_idx]), dtype=np.float32)
                area_frac = float(np.mean(prob_lr > 0.5))
                # Forged regions tend to form localized coherent foreground partitions (0.005 .. 0.45 area)
                if 0.005 <= area_frac <= 0.45 and iou_val >= 0.5:
                    vote_acc += (prob_lr * iou_val)

        # Combine prompt-localized minority mask votes with deterministic 2-means cosine partition over 64x64 embeddings
        emb_valid_h = max(1, min(64, int(round(64.0 * (vh / 1024.0)))))
        emb_valid_w = max(1, min(64, int(round(64.0 * (vw / 1024.0)))))
        emb_hwc = np.transpose(emb[0, :, :emb_valid_h, :emb_valid_w], (1, 2, 0))
        cos_prob_valid, cos_sep = _farthest_first_2means_cosine(emb_hwc)

        vote_norm = vote_acc / max(1.0, float(grid_side * grid_side) * 0.25)
        aligned_vote = map_output_to_oriented(np.clip(vote_norm, 0.0, 1.0), layout, is_discrete=False)

        # Remap valid 64x64 cosine clustering cleanly from valid embedding crop directly to oriented_shape
        from PIL import Image
        cos_img = Image.fromarray(cos_prob_valid.astype(np.float32), mode="F").resize(
            (w_o, h_o), resample=Image.Resampling.BILINEAR
        )
        cos_oriented = np.asarray(cos_img, dtype=np.float32)

        combined_map = np.clip(0.55 * cos_oriented + 0.45 * aligned_vote.map, 0.0, 1.0)
        img_score = float(np.clip(0.6 * cos_sep + 0.4 * float(np.percentile(combined_map, 95)), 0.0, 1.0))

        return RawLearnedForensicOutputs(
            model_id="safire-vit-b-adaptor-v1",
            model_version=f"safire-{entry_enc['upstream_commit'][:8]}",
            distribution_tier=entry_enc["distribution_tier"],
            image_raw_score=img_score,
            anomaly_map=combined_map,
            reliability_map=None,
            has_learned_reliability=False,
            native_output_shape=(emb_valid_h, emb_valid_w),
            upsampled_for_alignment=True,
            artifact_hashes={
                "encoder_onnx": f"sha256:{entry_enc['sha256']}",
                "decoder_onnx": f"sha256:{entry_dec['sha256']}",
            },
            extra_metrics={
                "grid_side": grid_side,
                "cosine_partition_sep": cos_sep,
                "best_prompt_iou": best_iou,
            },
        )
