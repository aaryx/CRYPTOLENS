"""ORB keypoint self-similarity analyzer for copy-move forgery detection."""

from __future__ import annotations

import cv2
import numpy as np
from PIL import Image

from .base import ClassicalForensicResult, check_image_bounds, empty_unsupported_result


class CopyMoveOrbAnalyzer:
    algorithm = "classical_copymove_orb"
    algorithm_version = "cryptolens.classical.copymove_orb.v1"
    supported_formats = ("PNG", "JPEG", "WEBP")
    required_assumptions = (
        "Assumes cloned regions contain sufficient corner/texture keypoints matching under Hamming ORB descriptors at distinct spatial separation.",
    )
    expected_failure_modes = (
        "Repeating architectural textures (bricks, windows, foliage) generate benign self-similarity matches cleanly.",
        "Smooth/flat cloned regions produce too few ORB keypoints.",
    )
    operational_limits = ("Bounded to max 2000 ORB keypoints; minimum spatial shift 24 px; max 24M pixels.",)

    def __init__(self, max_keypoints: int = 2000, min_spatial_dist: float = 24.0) -> None:
        self.max_keypoints = int(max_keypoints)
        self.min_spatial_dist = float(min_spatial_dist)

    def analyze(self, image: Image.Image) -> ClassicalForensicResult:
        bounds = check_image_bounds(image, min_dim=48)
        if isinstance(bounds, str):
            return empty_unsupported_result(
                algorithm=self.algorithm,
                algorithm_version=self.algorithm_version,
                supported_formats=self.supported_formats,
                required_assumptions=self.required_assumptions,
                expected_failure_modes=self.expected_failure_modes,
                operational_limits=self.operational_limits,
                reason=bounds,
            )

        gray = np.asarray(image.convert("L"), dtype=np.uint8)
        h, w = gray.shape
        orb = cv2.ORB_create(nfeatures=self.max_keypoints)
        kps, desc = orb.detectAndCompute(gray, None)

        anom = np.zeros((h, w), dtype=np.float32)
        matched_pairs = 0
        if desc is not None and len(kps) >= 6:
            bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
            matches = bf.knnMatch(desc, desc, k=3)
            pts = []
            for m_list in matches:
                if len(m_list) < 2:
                    continue
                for m in m_list[1:]:
                    if m.distance <= 24:
                        p1 = kps[m.queryIdx].pt
                        p2 = kps[m.trainIdx].pt
                        if float(np.hypot(p1[0] - p2[0], p1[1] - p2[1])) >= self.min_spatial_dist:
                            pts.append((p1, p2))
                            break
            matched_pairs = len(pts)
            if matched_pairs >= 3:
                for p1, p2 in pts:
                    cv2.circle(anom, (int(round(p1[0])), int(round(p1[1]))), 14, 1.0, thickness=-1)
                    cv2.circle(anom, (int(round(p2[0])), int(round(p2[1]))), 14, 1.0, thickness=-1)
                anom = cv2.GaussianBlur(anom, (25, 25), 0)
                if float(anom.max()) > 0:
                    anom = np.clip(anom / float(anom.max()), 0.0, 1.0).astype(np.float32)

        kp_density_ok = len(kps) >= 50 if kps is not None else False
        rel = np.full((h, w), 0.70 if kp_density_ok else 0.20, dtype=np.float32)
        return ClassicalForensicResult(
            algorithm=self.algorithm,
            algorithm_version=self.algorithm_version,
            status="OK",
            supported_formats=self.supported_formats,
            required_assumptions=self.required_assumptions,
            expected_failure_modes=self.expected_failure_modes,
            operational_limits=self.operational_limits,
            anomaly_map=anom,
            reliability_map=rel,
            summary_metrics={
                "keypoint_count": len(kps) if kps is not None else 0,
                "matched_pair_count": matched_pairs,
                "mean_anomaly": round(float(anom.mean()), 5),
            },
            benign_confounder_warnings=("Periodic repeating textures (brick, grass, tiles) legitimately trigger ORB keypoint self-matches.",),
            non_cryptographic_disclaimer="ORB self-similarity heatmaps cannot distinguish natural repeating geometry from cloned forgeries cleanly.",
        )
