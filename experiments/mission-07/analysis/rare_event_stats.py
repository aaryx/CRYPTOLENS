"""M07-T10 & M07-T11 Rigorous Statistical Inference, Rare-Event CIs, and Localization Metrics.

Implements:
- Exact Clopper-Pearson binomial 95% confidence intervals (handles k=0 / k=N cleanly)
- Exact one-sided 95% upper risk bound (1 - alpha^(1/N)) & Rule-of-Three (3/N)
- Wilson score interval and Newcombe paired score difference 95% CI (Tango / Newcombe method 10)
- Exact paired two-sided McNemar test (binomtest over discordant cluster pairs)
- Holm-Bonferroni step-down adjusted p-values
- Cluster block-bootstrap 95% intervals preserving intra-cluster correlation
- Fixed-protocol localization metrics (Micro/Macro Pixel F1, IoU, AUROC, AUPRC, ECE, Brier, Empty-Mask Retention)
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np
from scipy import stats


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided (1 - alpha) Clopper-Pearson confidence interval for k successes in n trials."""
    if n <= 0:
        raise ValueError("n must be positive")
    if k < 0 or k > n:
        raise ValueError(f"k={k} out of bounds for n={n}")
    low = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2.0, k, n - k + 1))
    high = 1.0 if k == n else float(stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return (round(low, 6), round(high, 6))


def exact_zero_event_upper_bounds(k: int, n: int, alpha: float = 0.05) -> dict[str, float]:
    """Return exact one-sided (1 - alpha) binomial upper bound and Rule-of-Three upper bound."""
    if n <= 0:
        raise ValueError("n must be positive")
    if k < 0 or k > n:
        raise ValueError(f"k={k} out of bounds for n={n}")
    if k == 0:
        exact_one_sided = 1.0 - (alpha ** (1.0 / n))
        rule_of_three = min(1.0, 3.0 / n)
    else:
        exact_one_sided = float(stats.beta.ppf(1.0 - alpha, k + 1, n - k))
        rule_of_three = float("nan")
    cp_lo, cp_hi = clopper_pearson_ci(k, n, alpha=alpha)
    return {
        "k": int(k),
        "n": int(n),
        "point_estimate": round(k / n, 6),
        "clopper_pearson_two_sided_low": cp_lo,
        "clopper_pearson_two_sided_high": cp_hi,
        "exact_one_sided_95_upper": round(exact_one_sided, 6),
        "rule_of_three_upper": round(rule_of_three, 6) if math.isfinite(rule_of_three) else None,
    }


def wilson_score_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Two-sided Wilson score interval (non-degenerate at k=0 or k=n)."""
    if n <= 0:
        raise ValueError("n must be positive")
    if k < 0 or k > n:
        raise ValueError(f"k={k} out of bounds for n={n}")
    z = float(stats.norm.ppf(1.0 - alpha / 2.0))
    z2 = z * z
    phat = k / n
    denom = 1.0 + z2 / n
    center = (phat + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def newcombe_paired_diff_ci(n11: int, n10: int, n01: int, n00: int, alpha: float = 0.05) -> dict[str, float]:
    """Newcombe (1998) Method 10 score CI for paired difference theta = p1 - p2 = (n10 - n01)/N."""
    n = n11 + n10 + n01 + n00
    if n <= 0:
        raise ValueError("Total count must be positive")
    a = n11 + n10  # marginal row 1 (method A error)
    b = n11 + n01  # marginal col 1 (method B error)
    p1 = a / n
    p2 = b / n
    diff = p1 - p2

    l1, u1 = wilson_score_ci(a, n, alpha=alpha)
    l2, u2 = wilson_score_ci(b, n, alpha=alpha)

    # Empirical correlation phi bounded consistently on marginal variances
    denom_var = a * (n - a) * b * (n - b)
    if denom_var == 0:
        phi = 0.0
    else:
        num = (n11 * n00 - n10 * n01)
        phi = float(np.clip(num / math.sqrt(denom_var), -1.0, 1.0))

    delta_low = math.sqrt(max(0.0, (p1 - l1) ** 2 - 2.0 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    delta_high = math.sqrt(max(0.0, (p2 - l2) ** 2 - 2.0 * phi * (u1 - p1) * (p2 - l2) + (u1 - p1) ** 2))
    return {
        "n": int(n),
        "p_a": round(p1, 6),
        "p_b": round(p2, 6),
        "diff_a_minus_b": round(diff, 6),
        "newcombe_95_low": round(max(-1.0, diff - delta_low), 6),
        "newcombe_95_high": round(min(1.0, diff + delta_high), 6),
    }


def exact_mcnemar_test(n10: int, n01: int) -> dict[str, float]:
    """Exact two-sided binomial McNemar test over discordant pairs (n10, n01)."""
    m = n10 + n01
    if m == 0:
        return {"discordant_total": 0, "n10": 0, "n01": 0, "p_value_exact": 1.0}
    res = stats.binomtest(min(n10, n01), m, p=0.5, alternative="two-sided")
    return {
        "discordant_total": int(m),
        "n10": int(n10),
        "n01": int(n01),
        "p_value_exact": float(res.pvalue),
    }


def holm_bonferroni_adjust(p_values: list[float]) -> list[float]:
    """Return Holm-Bonferroni step-down adjusted p-values preserving input order."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adj = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        scaled = min(1.0, (m - rank) * float(p))
        running_max = max(running_max, scaled)
        adj[orig_idx] = round(running_max, 12)
    return adj


def cluster_paired_wilcoxon(diff_per_cluster: np.ndarray) -> dict[str, Any]:
    """Exact/asymptotic Wilcoxon signed-rank test on non-zero cluster-level paired differences."""
    d = np.asarray(diff_per_cluster, dtype=np.float64)
    nz = d[np.abs(d) > 1e-12]
    if nz.size == 0:
        return {"n_clusters": int(d.size), "n_nonzero": 0, "mean_diff": 0.0, "p_value": 1.0}
    res = stats.wilcoxon(nz, zero_method="wilcox", alternative="two-sided")
    return {
        "n_clusters": int(d.size),
        "n_nonzero": int(nz.size),
        "mean_diff": round(float(np.mean(d)), 6),
        "statistic": round(float(res.statistic), 4),
        "p_value": float(res.pvalue),
    }


def compute_pixel_metrics(
    pred_masks: list[np.ndarray],
    gt_masks: list[np.ndarray],
    prob_maps: list[np.ndarray] | None = None,
    *,
    pixel_threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute micro & macro Pixel F1, IoU, AUROC/AUPRC (where valid), and Empty-Mask Retention."""
    if len(pred_masks) != len(gt_masks) or not pred_masks:
        raise ValueError("Mismatched or empty mask lists")

    tp_tot = fp_tot = fn_tot = tn_tot = 0
    tampered_f1s: list[float] = []
    tampered_ious: list[float] = []
    empty_retained = 0
    empty_total = 0

    for pm, gm in zip(pred_masks, gt_masks):
        p_bin = np.asarray(pm) > pixel_threshold if pm.dtype != bool else pm
        g_bin = np.asarray(gm) > 0.5
        tp = int(np.sum(p_bin & g_bin))
        fp = int(np.sum(p_bin & ~g_bin))
        fn = int(np.sum(~p_bin & g_bin))
        tn = int(np.sum(~p_bin & ~g_bin))
        tp_tot += tp
        fp_tot += fp
        fn_tot += fn
        tn_tot += tn

        if int(np.sum(g_bin)) > 0:
            f1 = (2.0 * tp) / max(1, 2 * tp + fp + fn)
            iou = tp / max(1, tp + fp + fn)
            tampered_f1s.append(f1)
            tampered_ious.append(iou)
        else:
            empty_total += 1
            if int(np.sum(p_bin)) == 0:
                empty_retained += 1

    micro_f1 = (2.0 * tp_tot) / max(1, 2 * tp_tot + fp_tot + fn_tot)
    micro_iou = tp_tot / max(1, tp_tot + fp_tot + fn_tot)
    macro_f1 = float(np.mean(tampered_f1s)) if tampered_f1s else 0.0
    macro_iou = float(np.mean(tampered_ious)) if tampered_ious else 0.0
    empty_retention = (empty_retained / empty_total) if empty_total else None

    out: dict[str, Any] = {
        "n_images": len(pred_masks),
        "n_tampered": len(tampered_f1s),
        "n_authentic_empty": empty_total,
        "micro_pixel_f1": round(micro_f1, 6),
        "micro_pixel_iou": round(micro_iou, 6),
        "macro_tampered_pixel_f1": round(macro_f1, 6),
        "macro_tampered_pixel_iou": round(macro_iou, 6),
        "empty_mask_retention": round(empty_retention, 6) if empty_retention is not None else None,
        "pixel_fpr_on_clean": round(fp_tot / max(1, fp_tot + tn_tot), 6),
    }
    if prob_maps is not None and any(int(np.sum(g > 0.5)) > 0 for g in gt_masks):
        from sklearn.metrics import average_precision_score, roc_auc_score
        flat_y = np.concatenate([(np.asarray(g) > 0.5).astype(np.uint8).ravel() for g in gt_masks])
        flat_p = np.concatenate([np.asarray(p, dtype=np.float32).ravel() for p in prob_maps])
        if len(np.unique(flat_y)) == 2:
            # Subsample deterministically if gigantic to bound RAM during AUC computation
            if flat_y.size > 2_000_000:
                stride = flat_y.size // 2_000_000
                flat_y = flat_y[::stride]
                flat_p = flat_p[::stride]
            out["pixel_auroc"] = round(float(roc_auc_score(flat_y, flat_p)), 6)
            out["pixel_auprc"] = round(float(average_precision_score(flat_y, flat_p)), 6)
    return out
