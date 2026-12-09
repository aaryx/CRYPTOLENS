"""Detection reliability, threshold selection, negative controls, and Clopper-Pearson CI script (`M04-T10`)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import numpy as np
from PIL import Image
from scipy.stats import beta

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptolens_ref.watermark import (
    ClassicalDctQimBackend,
    OfflineTrustMarkOnnxBackend,
    generate_random_locator_payload,
)

OUT_DIR = Path(__file__).resolve().parent


def _clopper_pearson_95(k: int, n: int) -> tuple[float, float]:
    alpha = 0.05
    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return round(lo, 4), round(hi, 4)


def _synth_image(seed: int, style: int, size: int = 256) -> Image.Image:
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:size, 0:size]
    arr = np.zeros((size, size, 3), dtype=np.float32)
    if style == 0:  # Smooth gradient + fine texture
        arr[:, :, 0] = 60 + (xx / size) * 140 + rng.normal(0, 4, (size, size))
        arr[:, :, 1] = 80 + (yy / size) * 120 + rng.normal(0, 4, (size, size))
        arr[:, :, 2] = 100 + 30 * np.sin((xx + yy) / 25.0) + rng.normal(0, 4, (size, size))
    elif style == 1:  # High-frequency checker/wave
        arr[:, :, 0] = 128 + 60 * np.sin(xx / 6.0) * np.cos(yy / 7.0) + rng.normal(0, 9, (size, size))
        arr[:, :, 1] = 128 + 50 * np.sin((xx - yy) / 9.0) + rng.normal(0, 9, (size, size))
        arr[:, :, 2] = 128 + 55 * np.cos((xx + yy) / 11.0) + rng.normal(0, 9, (size, size))
    else:  # Low-contrast flat tint
        arr[:, :, :] = rng.integers(80, 180, (1, 1, 3)) + rng.normal(0, 2.0, (size, size, 3))
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="RGB")


def _eval_cohort(tm: OfflineTrustMarkOnnxBackend, dct: ClassicalDctQimBackend, seeds: list[int], n_cross: int) -> dict:
    pos_margins, pos_ok, pos_exact, pos_ber = [], 0, 0, []
    neg_margins, neg_fp = [], 0
    cross_margins, cross_fp = [], 0

    for i, s in enumerate(seeds):
        im = _synth_image(s, i % 3)
        # Negative control
        neg_res = tm.decode(im)
        neg_margins.append(neg_res.confidence_margin)
        if neg_res.detected:
            neg_fp += 1

        # Positive watermarked
        pl = generate_random_locator_payload(namespace_id=1, ecc_schema_id=1)
        stego = tm.encode(im, pl, strength=1.0, creator_opt_in=True)
        pos_res = tm.decode(stego, expected_bitstring=pl.raw_bitstring)
        pos_margins.append(pos_res.confidence_margin)
        if pos_res.detected:
            pos_ok += 1
        if pos_res.payload is not None and pos_res.payload.locator_hex == pl.locator_hex:
            pos_exact += 1
        if pos_res.ber is not None:
            pos_ber.append(pos_res.ber)

    for j in range(n_cross):
        im = _synth_image(seeds[j] + 50000, j % 2)
        pl = generate_random_locator_payload(namespace_id=2, ecc_schema_id=1)
        dct_img = dct.encode(im, pl)
        cr_res = tm.decode(dct_img)
        cross_margins.append(cr_res.confidence_margin)
        if cr_res.detected:
            cross_fp += 1

    total_neg = len(seeds) + n_cross
    total_fp = neg_fp + cross_fp
    return {
        "n_pos": len(seeds),
        "n_unwatermarked_neg": len(seeds),
        "n_cross_algorithm_neg": n_cross,
        "pos_detected": pos_ok,
        "pos_exact_locator": pos_exact,
        "tpr": round(pos_ok / len(seeds), 4),
        "tpr_ci95": _clopper_pearson_95(pos_ok, len(seeds)),
        "mean_ber": round(float(np.mean(pos_ber)), 6) if pos_ber else None,
        "neg_false_positives": neg_fp,
        "cross_false_positives": cross_fp,
        "combined_fpr": round(total_fp / total_neg, 4),
        "combined_fpr_ci95": _clopper_pearson_95(total_fp, total_neg),
        "pos_margin_min_median_max": [round(float(np.min(pos_margins)), 3), round(float(np.median(pos_margins)), 3), round(float(np.max(pos_margins)), 3)],
        "neg_margin_min_median_max": [round(float(np.min(neg_margins + cross_margins)), 3), round(float(np.median(neg_margins + cross_margins)), 3), round(float(np.max(neg_margins + cross_margins)), 3)],
    }


def main() -> int:
    # Step 1: Calibration cohort with threshold=0.0 (BCH ECC gate only) to observe raw margins
    tm_raw = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT, logit_margin_threshold=0.0)
    dct = ClassicalDctQimBackend()

    cal_res = _eval_cohort(tm_raw, dct, list(range(1000, 1012)), n_cross=6)
    pos_min = cal_res["pos_margin_min_median_max"][0]
    neg_max = cal_res["neg_margin_min_median_max"][2]
    # Freeze margin midpoint conservatively above neg_max if separable, else safe floor 0.5
    frozen_thresh = round(max(0.5, 0.5 * (pos_min + neg_max)), 3)

    # Step 2: Held-out evaluation strictly using frozen threshold
    tm_frozen = OfflineTrustMarkOnnxBackend.from_lockfile(REPO_ROOT / "models" / "model-lock.json", repo_root=REPO_ROOT, logit_margin_threshold=frozen_thresh)
    eval_res = _eval_cohort(tm_frozen, dct, list(range(2000, 2020)), n_cross=10)

    out = {
        "schema_version": "1.0.0",
        "calibration_split": cal_res,
        "frozen_logit_margin_threshold": frozen_thresh,
        "heldout_eval_split": eval_res,
        "statistical_resolution_note": (
            f"Held-out negative pool has N={eval_res['n_unwatermarked_neg'] + eval_res['n_cross_algorithm_neg']}; "
            "even 0 observed false positives yields a 95% upper confidence bound of "
            f"{eval_res['combined_fpr_ci95'][1]:.4f}, so sub-1e-3 FPR is NOT claimed."
        ),
    }
    (OUT_DIR / "calibration_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
