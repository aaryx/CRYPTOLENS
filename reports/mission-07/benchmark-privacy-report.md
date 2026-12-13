# CRYPTOLENS — Mission 07 Local-First Privacy & Network Isolation Audit (`M07-T14`)

**Audit Script:** [`experiments/mission-07/analysis/run_privacy_and_cost_audit.py`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/analysis/run_privacy_and_cost_audit.py)  
**Machine-Readable Evidence:** [`experiments/mission-07/results/privacy_and_cost_results.json`](file:///d:/Project/CRYPTOLENS/experiments/mission-07/results/privacy_and_cost_results.json)

---

## 1. Empirical Zero-Egress Enforcement Under Hostile Media Fixtures

With Python networking hooks (`socket.socket`, `socket.getaddrinfo`, `socket.create_connection`, `urllib.request.urlopen`) wrapped to record any outbound call and fail closed (`PermissionError`), we executed `analyze_media_four_signal(..., config=OrchestratorConfig(mode="offline_strict", watermark_mode="trustmark", passive_mode="classical"))` against three high-risk fixtures:

| Fixture (`m07_c2pa_official` / Cohort) | Network Vector Tested | Outbound Socket/DNS/HTTP Attempts | `network_egress_allowed` Flag | Final `reconcile_v2` Decision |
|---|---|---:|---|---|
| **`ocsp.jpg`** (`c2pa-rs` official) | Embedded OCSP responder AIA URL inside X.509 cert | **`0`** | `False` (all records) | `UNTRUSTED_SIGNER` *(offline without official C2PA trust bundle; never leaks OCSP query)* |
| **`cloud.jpg`** (`c2pa-rs` official) | Remote cloud C2PA manifest URI (`c2pa.url`) | **`0`** | `False` (all records) | `LOW_ANOMALY_NO_PROVENANCE` / C2PA `UNAVAILABLE` *(never dereferences remote URI)* |
| **`m07_src_000_S0_authentic.jpg`** | Full C2PA + TrustMark Q + Offline Registry + Passive | **`0`** | `False` (all records) | Signed lineage verified purely offline without telemetry |

## 2. Dataset & Artifact Governance Boundaries Enforced
- All `160` CC0 photos, `1,140` generated cohort assets, `m07_ephemeral_pki/*.key`, `m07_wm_registry/`, and `TruFor` research samples live strictly inside `.gitignore`-excluded `data/raw/` and `datasets/cache/`.
- `OfflineForensicOnnxBackend` and `OfflineTrustMarkOnnxBackend` disable all runtime downloads (`model-lock.json` SHA-256 verification required before ONNX session load).
- Remaining platform-level boundary: subprocess native `c2pa-rs` calls inherit offline options via `C2paInspectOptions { mode: ExecutionMode::OfflineStrict }`; OS-level packet filtering (e.g., Windows Firewall / CI container egress block) additionally enforces process-level offline guarantees in `crates/cryptolens-provenance` tests (`offline_ocsp_and_remote_url_blocked`).
