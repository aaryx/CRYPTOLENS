# CRYPTOLENS Mission 05: Forensic Privacy Assessment & Zero-Egress Verification (`M05-T16`)

**Verification Artifact:** [forensics_privacy_canary.json](file:///d:/Project/CRYPTOLENS/experiments/native-privacy/forensics_privacy_canary.json)  
**Test Script:** [run_forensics_offline_canary.py](file:///d:/Project/CRYPTOLENS/experiments/native-privacy/run_forensics_offline_canary.py)  
**Privacy Skill Applied:** `cryptolens-privacy-engineering`

---

## 1. Threat Vectors Audited for Passive Image Forensics

1. **Silent Model Fetching at Inference Time**: Frameworks like `timm`, `torch.hub`, and `huggingface_hub` often default to fetching remote configs or weights over HTTPS during model initialization, leaking user activity and IP address to model CDNs whenever an unauthenticated image is inspected.
2. **External ONNX Data Path Leakage (`CWE-22`)**: ONNX models referencing relative or parent-directory `.onnx.data` files could probe arbitrary host paths.
3. **Local Host Metadata Leakage in Evidence JSON**: Serialized reports or `EvidenceRecord` attributes embedding `D:\Project\...` or `C:\Users\<user>\...` paths compromise journalist/investigator workstation privacy when reports are shared.
4. **Indirect Outbound Resolution via Adversarial C2PA/EXIF Payloads**: Even when passive models run after C2PA parsing, combined pipelines must keep `network_egress_allowed = false` and `HF_HUB_OFFLINE = "1"`.

---

## 2. Safeguards Implemented & Verified

| Control | Implementation Location | Empirical Verification |
|---|---|---|
| **Offline-Only ONNX Model Lock** | `src/cryptolens_ref/forensics/backend.py` (`OfflineForensicOnnxBackend`) | Loads strictly local SHA-256-verified `.onnx` files (`external_data_used: false`); never imports HuggingFace/GitHub network clients at runtime. |
| **Zero-Pickle Execution Runtime** | `models/model-lock.json`, `.venv` | No `.pth`/`.ckpt`/pickle weights deserialized in `.venv` runtime; SafeTensors -> Opset 17 `.onnx` isolated cleanly in `.conv_venv`. |
| **Zero Local Path Exposure** | `src/cryptolens_ref/forensics/reporting.py` | Verified `forensics_privacy_canary.json`: `"no_local_path_leak_in_report": true` (`0` occurrences of `CRYPTOLENS`, `Users`, or `D:\`). |
| **Strict Offline Execution Environment** | `schemas/forensic-localization.v1.schema.json` | Enforces `"network_egress_allowed": { "const": false }`. Python & Rust `reconcile` reject `offline_strict` records with `network_egress_allowed = true`. |

---

## 3. Empirical Loopback HTTP Canary & Socket Interception Results

Executed `run_forensics_offline_canary.py` with:
- A live loopback HTTP server (`HTTP_PROXY` / `HTTPS_PROXY` pointed to `127.0.0.1:<ephemeral_port>`),
- `HF_HUB_OFFLINE="1"`,
- Monkeypatched `socket.create_connection` logging and blocking every outbound socket attempt,
- End-to-end execution of: `canonicalize_for_forensics` -> all `5` classical analyzers -> `TruFor` ONNX inference -> `SAFIRE` ONNX encoder+decoder inference -> `analyze_passive_localization` -> `build_localization_report` -> `paint_state_overlay` -> Python `reconcile` -> compiled release Rust binary `cryptolens-fixtures.exe reconcile-json`.

**Observed Canary Results:**
- **`proxy_http_requests_observed`:** **`0`**
- **`python_socket_connect_attempts`:** **`[]`** (`0` attempts)
- **`zero_network_egress_verified`:** **`true`** (all `8/8` pipeline stages succeeded offline cleanly).
