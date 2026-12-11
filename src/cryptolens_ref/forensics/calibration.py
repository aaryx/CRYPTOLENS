"""Calibration fitting, risk-coverage metrics, and cluster bootstrap CI computation (M05-T10)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path
from typing import Any

import numpy as np


@dataclass(frozen=True)
class FittedDetectorCalibration:
    detector_id: str
    platt_coef: float
    platt_intercept: float
    image_threshold: float
    pixel_threshold: float
    abstain_band: tuple[float, float] | None
    calibration_ece: float
    calibration_brier: float
    calibration_empirical_fpr: float
    fit_sample_count: int
    fit_cluster_count: int
    fit_split: str = "calibration"

    def apply_platt(self, raw_scores: np.ndarray | float) -> np.ndarray | float:
        z = self.platt_coef * np.asarray(raw_scores, dtype=np.float64) + self.platt_intercept
        out = np.where(z >= 0.0, 1.0 / (1.0 + np.exp(-np.clip(z, -40.0, 40.0))), np.exp(np.clip(z, -40.0, 40.0)) / (1.0 + np.exp(np.clip(z, -40.0, 40.0))))
        if np.ndim(raw_scores) == 0:
            return float(np.clip(out, 0.0, 1.0))
        return np.clip(out, 0.0, 1.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "platt_coef": self.platt_coef,
            "platt_intercept": self.platt_intercept,
            "image_threshold": self.image_threshold,
            "pixel_threshold": self.pixel_threshold,
            "abstain_band": list(self.abstain_band) if self.abstain_band is not None else None,
            "calibration_ece": self.calibration_ece,
            "calibration_brier": self.calibration_brier,
            "calibration_empirical_fpr": self.calibration_empirical_fpr,
            "fit_sample_count": self.fit_sample_count,
            "fit_cluster_count": self.fit_cluster_count,
            "fit_split": self.fit_split,
        }


def fit_regularized_platt(scores: np.ndarray, labels: np.ndarray, l2_reg: float = 1e-2) -> tuple[float, float]:
    """Fit L2-regularized 1D logistic scaling on bounded scores [0, 1] via deterministic Newton steps."""
    x = np.asarray(scores, dtype=np.float64)
    y = np.asarray(labels, dtype=np.float64)
    if x.size == 0 or len(np.unique(y)) < 2:
        return 1.0, 0.0

    # Initialize deterministic bias at log-odds prior
    pos = float(np.sum(y > 0.5))
    neg = float(np.sum(y <= 0.5))
    a = 2.0
    b = math.log((pos + 0.5) / (neg + 0.5)) - a * float(np.mean(x))

    for _ in range(40):
        z = np.clip(a * x + b, -30.0, 30.0)
        p = 1.0 / (1.0 + np.exp(-z))
        w = p * (1.0 - p) + 1e-6
        g_a = float(np.sum((p - y) * x)) + l2_reg * a
        g_b = float(np.sum(p - y)) + l2_reg * b * 0.1
        h_aa = float(np.sum(w * x * x)) + l2_reg
        h_ab = float(np.sum(w * x))
        h_bb = float(np.sum(w)) + l2_reg * 0.1
        det = h_aa * h_bb - h_ab * h_ab
        if abs(det) < 1e-12:
            break
        step_a = (h_bb * g_a - h_ab * g_b) / det
        step_b = (-h_ab * g_a + h_aa * g_b) / det
        a -= step_a
        b -= step_b
        if abs(step_a) < 1e-7 and abs(step_b) < 1e-7:
            break

    # Keep slope non-negative if monotone expectation inverted only by tiny noise
    if a < 0.0:
        a = 0.0
        b = math.log((pos + 0.5) / (neg + 0.5))
    return float(a), float(b)


def compute_ece_and_brier(probs: np.ndarray, labels: np.ndarray, n_bins: int = 10) -> tuple[float, float]:
    p = np.clip(np.asarray(probs, dtype=np.float64), 0.0, 1.0)
    y = np.asarray(labels, dtype=np.float64)
    if p.size == 0:
        return 0.0, 0.0
    brier = float(np.mean((p - y) ** 2))
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = float(p.size)
    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        if i == n_bins - 1:
            m = (p >= lo) & (p <= hi)
        else:
            m = (p >= lo) & (p < hi)
        if np.any(m):
            acc = float(np.mean(y[m]))
            conf = float(np.mean(p[m]))
            ece += (float(np.sum(m)) / n) * abs(acc - conf)
    return float(ece), brier


def compute_auroc(scores: np.ndarray, labels: np.ndarray) -> float | None:
    y = np.asarray(labels, dtype=np.int32)
    s = np.asarray(scores, dtype=np.float64)
    pos = s[y == 1]
    neg = s[y == 0]
    if pos.size == 0 or neg.size == 0:
        return None
    wins = 0.0
    for vp in pos:
        wins += float(np.sum(vp > neg)) + 0.5 * float(np.sum(vp == neg))
    return wins / float(pos.size * neg.size)


def compute_auprc(scores: np.ndarray, labels: np.ndarray) -> float | None:
    y = np.asarray(labels, dtype=np.int32)
    s = np.asarray(scores, dtype=np.float64)
    total_pos = int(np.sum(y == 1))
    if total_pos == 0 or y.size == 0:
        return None
    order = np.argsort(-s, kind="mergesort")
    ys = y[order]
    tp = np.cumsum(ys == 1)
    fp = np.cumsum(ys == 0)
    prec = tp / np.maximum(tp + fp, 1)
    rec = tp / float(total_pos)
    ap = 0.0
    prev_rec = 0.0
    for pr, rc, lbl in zip(prec, rec, ys):
        if lbl == 1:
            ap += float(pr) * float(rc - prev_rec)
            prev_rec = float(rc)
    return float(ap)


def compute_risk_coverage_aurc(probs: np.ndarray, labels: np.ndarray, threshold: float, confidences: np.ndarray | None = None) -> dict[str, Any]:
    """Compute discrete risk-coverage curve and normalized AURC."""
    p = np.asarray(probs, dtype=np.float64)
    y = np.asarray(labels, dtype=np.int32)
    n = int(y.size)
    if n == 0:
        return {"aurc": None, "curve": []}
    preds = (p >= threshold).astype(np.int32)
    errors = (preds != y).astype(np.float64)
    conf = np.asarray(confidences, dtype=np.float64) if confidences is not None else np.abs(p - 0.5) * 2.0
    order = np.argsort(-conf, kind="mergesort")
    sorted_err = errors[order]
    curve = []
    risks = []
    covs = []
    for k in range(1, n + 1):
        cov = k / float(n)
        risk = float(np.mean(sorted_err[:k]))
        covs.append(cov)
        risks.append(risk)
        if k in {max(1, int(round(f * n))) for f in (0.5, 0.6, 0.7, 0.8, 0.9, 1.0)}:
            curve.append({"coverage": round(cov, 4), "risk": round(risk, 6)})
    aurc = float(np.trapezoid(risks, covs)) if hasattr(np, "trapezoid") else float(np.trapz(risks, covs))
    return {"aurc": aurc, "full_coverage_risk": risks[-1], "curve": curve}


def fit_calibration_on_split(
    *,
    detector_id: str,
    raw_scores: np.ndarray,
    labels: np.ndarray,
    source_ids: list[str],
    pixel_probs_pos: list[np.ndarray],
    pixel_masks_pos: list[np.ndarray],
    pixel_probs_neg: list[np.ndarray],
    split_names: list[str],
) -> FittedDetectorCalibration:
    """Fit frozen Platt calibration + thresholds STRICTLY on calibration split."""
    if any(s != "calibration" for s in split_names):
        raise ValueError(f"Split leakage guard triggered: non-calibration sample passed ({set(split_names)})")

    scores = np.asarray(raw_scores, dtype=np.float64)
    y = np.asarray(labels, dtype=np.int32)
    a, b = fit_regularized_platt(scores, y)
    cal = 1.0 / (1.0 + np.exp(-np.clip(a * scores + b, -40.0, 40.0)))

    # Select threshold maximizing Youden J = TPR - FPR in [0.20, 0.80]
    best_j = -2.0
    best_tau = 0.50
    for cand in np.linspace(0.20, 0.80, 61):
        preds = cal >= cand
        pos = y == 1
        neg = y == 0
        tpr = float(np.mean(preds[pos])) if np.any(pos) else 0.0
        fpr = float(np.mean(preds[neg])) if np.any(neg) else 0.0
        j = tpr - fpr
        if j > best_j or (abs(j - best_j) < 1e-9 and abs(cand - 0.50) < abs(best_tau - 0.50)):
            best_j = j
            best_tau = float(cand)

    # Fit fixed pixel threshold across manipulated + control calibration pixels
    best_px_f1 = -1.0
    best_px_tau = 0.50
    for cand_px in (0.30, 0.40, 0.50, 0.60, 0.70):
        tp = fp = fn = 0
        for pmap, mask in zip(pixel_probs_pos, pixel_masks_pos):
            pred = pmap >= cand_px
            gt = mask > 0
            tp += int(np.sum(pred & gt))
            fp += int(np.sum(pred & (~gt)))
            fn += int(np.sum((~pred) & gt))
        neg_fp = sum(int(np.sum(pmap >= cand_px)) for pmap in pixel_probs_neg)
        neg_tot = sum(int(pmap.size) for pmap in pixel_probs_neg)
        neg_fpr = neg_fp / float(max(1, neg_tot))
        if neg_fpr > 0.12 and cand_px < 0.70:
            continue
        f1 = (2.0 * tp) / float(max(1, 2 * tp + fp + fn))
        if f1 > best_px_f1:
            best_px_f1 = f1
            best_px_tau = cand_px

    ece, brier = compute_ece_and_brier(cal, y)
    emp_fpr = float(np.mean((cal >= best_tau)[y == 0])) if np.any(y == 0) else 0.0
    abstain_lo = round(max(0.05, best_tau - 0.06), 4)
    abstain_hi = round(min(0.95, best_tau + 0.06), 4)

    return FittedDetectorCalibration(
        detector_id=detector_id,
        platt_coef=a,
        platt_intercept=b,
        image_threshold=round(best_tau, 4),
        pixel_threshold=float(best_px_tau),
        abstain_band=(abstain_lo, abstain_hi),
        calibration_ece=ece,
        calibration_brier=brier,
        calibration_empirical_fpr=emp_fpr,
        fit_sample_count=int(y.size),
        fit_cluster_count=len(set(source_ids)),
    )


def cluster_bootstrap_ci(
    *,
    source_ids: list[str],
    probs: np.ndarray,
    labels: np.ndarray,
    threshold: float,
    n_boot: int = 2000,
    seed: int = 20261211,
) -> dict[str, dict[str, float | None]]:
    """Compute source-cluster bootstrap 95% percentile CIs without pseudoreplication."""
    clusters = sorted(set(source_ids))
    by_cluster: dict[str, list[int]] = {c: [] for c in clusters}
    for idx, src in enumerate(source_ids):
        by_cluster[src].append(idx)

    rng = np.random.default_rng(seed)
    aurocs: list[float] = []
    f1s: list[float] = []
    bal_accs: list[float] = []

    p_arr = np.asarray(probs, dtype=np.float64)
    y_arr = np.asarray(labels, dtype=np.int32)

    for _ in range(n_boot):
        drawn = rng.choice(len(clusters), size=len(clusters), replace=True)
        idxs: list[int] = []
        for ci in drawn:
            idxs.extend(by_cluster[clusters[int(ci)]])
        yb = y_arr[idxs]
        pb = p_arr[idxs]
        if len(np.unique(yb)) < 2:
            continue
        auc = compute_auroc(pb, yb)
        if auc is not None:
            aurocs.append(auc)
        preds = (pb >= threshold).astype(np.int32)
        tp = int(np.sum((preds == 1) & (yb == 1)))
        tn = int(np.sum((preds == 0) & (yb == 0)))
        fp = int(np.sum((preds == 1) & (yb == 0)))
        fn = int(np.sum((preds == 0) & (yb == 1)))
        tpr = tp / float(max(1, tp + fn))
        tnr = tn / float(max(1, tn + fp))
        bal_accs.append(0.5 * (tpr + tnr))
        f1s.append((2.0 * tp) / float(max(1, 2 * tp + fp + fn)))

    def _ci(vals: list[float]) -> dict[str, float | None]:
        if len(vals) < 10:
            return {"low": None, "high": None}
        return {
            "low": round(float(np.percentile(vals, 2.5)), 4),
            "high": round(float(np.percentile(vals, 97.5)), 4),
        }

    return {"auroc_ci95": _ci(aurocs), "f1_ci95": _ci(f1s), "balanced_accuracy_ci95": _ci(bal_accs)}
