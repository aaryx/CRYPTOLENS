# CRYPTOLENS — Baseline Fairness & Protocol Parity Audit (`M07-T07`)

**Audit Date:** `2026-12-13`  
**Audit Script:** [`experiments/mission-07/analysis/audit_baseline_fairness.py`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/analysis/audit_baseline_fairness.py)  
**Target Module Audited:** [`experiments/hybrid-fusion/baselines/comparative_baselines.py`](file:///d:/Project/CRYPTOLENS/experiments/hybrid-fusion/baselines/comparative_baselines.py)

---

## 1. Systematic Comparator Audit Findings

| Comparator (`comparative_baselines.py`) | Frozen Threshold (`0.61`) Parity? | PKI (`TP-01`) & Spatial (`CF-05`) Visibility | Fair Comparison Verdict & Action for Mission 07 |
|---|---|---|---|
| `c2pa_only` | N/A | Sees `CRYPTOGRAPHIC_FACT` & `TRUST_POLICY_OBSERVATION` | **Fair single-signal baseline** (honest limitation: blind to pre-sign tampering & stripped media) |
| `spatial_only` | N/A | Sees `SPATIAL_INTEGRITY_PROOF` | **Fair single-signal baseline** (honest limitation: blind to PKI & missing spatial proof) |
| `watermark_only` | Uses `watermark_max_fpr=1e-3` | Sees `WATERMARK_OUTPUT` & registry mismatch | **Fair single-signal baseline** (blind to cross-image WM transfer when spatial absent) |
| `passive_forensic_only` | Uses frozen `0.61` (`cal.threshold_applied`) | Passive only | **Fair single-signal baseline** |
| `simple_rule_based_fusion` | Uses `0.61` via `passive_only` | Handles C2PA broken & Spatial broken; **omits explicit branch for `UNTRUSTED_SIGNER` (`UNKNOWN`)** | Minor structural gap reflects genuine naive rule engineering without PKI trust isolation; kept verbatim for comparison |
| `calibrated_statistical_fusion` | **Minor Drift (`0.62` vs frozen `0.61`)** + `[0.42, 0.62]` abstain band | Gates only on C2PA `INVALID_PROVENANCE`; **lacks hard gates for `UNTRUSTED_SIGNER` and `SPATIAL_INTEGRITY_VIOLATION`** | Documented honestly (`Probe 1` & `Probe 2`). Mission 07 evaluates **both** legacy `calibrated_statistical_fusion` AND a strengthened fairness comparator **`calibrated_crypto_gated_v2`** (adds C2PA + PKI + Spatial hard gates at exact frozen threshold `0.61`) so `cryptolens_v2_nexus_abstain` is tested against a maximally competent statistical pooler |
| `cryptolens_v1_reconcile` | Frozen `0.61` | Preserves hard violations; lacks DAG dedup & treats `CF-08` benign anomaly alongside valid crypto as ambiguous `CONFLICTING_EVIDENCE` | **Fair legacy ablation** (`Probe 3`) |
| `cryptolens_v2_nexus_abstain` | Frozen `0.61` | Full DAG dedup + `TP-01`/`OP-01` + `CF-01..09` non-concealment | **Primary proposed method** |

---

## 2. Empirical Fairness Probe Output (`audit_baseline_fairness.py`)

- **Probe 1 (`score = 0.615`, threshold parity check):** `passive_forensic_only`, `simple_rule_based_fusion`, `cryptolens_v1_reconcile`, and `cryptolens_v2_nexus_abstain` emit `MANIPULATION_SUSPECTED`, whereas legacy `calibrated_statistical_fusion` emits `ABSTAIN` due to its `0.62` upper threshold boundary. Our added `calibrated_crypto_gated_v2` enforces exact `>= 0.61` parity.
- **Probe 2 (`REVOKED` C2PA signer + clean `0.10` passive score):** `c2pa_only` emits `UNTRUSTED_SIGNER`, `simple_rule_based_fusion` falls through to `UNKNOWN` (`abstained=True`), `calibrated_statistical_fusion` averages `0.10` into `LOW_ANOMALY`, while `cryptolens_v1`/`v2` preserve `INVALID_PROVENANCE` (`TP-01_REVOKED_OR_UNTRUSTED_WITH_INTACT_MATH`).
- **Probe 3 (Intact trusted C2PA + Intact Spatial + `0.80` benign passive FP):** `simple_rule_based_fusion` and `calibrated_statistical_fusion` falsely accuse tampering (`MANIPULATION_SUSPECTED`), `cryptolens_v1_reconcile` collapses to `CONFLICTING_EVIDENCE`, while `cryptolens_v2_nexus_abstain` preserves `VERIFIED_PROVENANCE` while surfacing `[CF-03, CF-08]` warnings transparently.
