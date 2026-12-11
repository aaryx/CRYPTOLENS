# CRYPTOLENS Mission 05: Model & Runtime Security Report (`M05-T15`)

**Automated Security Suite:** [test_forensic_runtime_security.py](file:///d:/Project/CRYPTOLENS/tests/test_forensic_runtime_security.py) + [test_forensic_preprocessing_tdd.py](file:///d:/Project/CRYPTOLENS/tests/test_forensic_preprocessing_tdd.py) + [test_m05_comprehensive_suite.py](file:///d:/Project/CRYPTOLENS/tests/test_m05_comprehensive_suite.py)  
**Skills Applied:** `cryptolens-media-parser-security`, `sharp-edges`, `cryptolens-model-governance`

---

## 1. Attack & Fault Scenarios Verified

| ID | Threat / Failure Scenario | Component Tested | Observed Safe Handling |
|---|---|---|---|
| `SEC-F01` | Empty media byte buffer (`b""`) | `preprocessing.py` | Fails closed with `ForensicPreprocessError("FORENSIC_EMPTY_INPUT")` |
| `SEC-F02` | Unrecognized magic header (`%PDF-1.7 spoofed.jpg`) | `preprocessing.py` | Rejects pre-decode (`"FORENSIC_DECODE_FAILED"`) |
| `SEC-F03` | Truncated JPEG / truncated PNG `IHDR` / truncated WebP `RIFF` | `preprocessing.py` | Bounded failure (`"FORENSIC_DECODE_FAILED"`), zero crashes |
| `SEC-F04` | Multi-frame animated GIF spoofing/unsupported container | `preprocessing.py` | Explicit rejection (`"UNSUPPORTED_MULTIFRAME"`) |
| `SEC-F05` | Oversized encoded byte length > `max_encoded_bytes` | `preprocessing.py` | Bounded pre-decode guard (`"FORENSIC_LIMIT_ENCODED_BYTES"`) |
| `SEC-F06` | Oversized pixel dimensions / pixel-count decompression bomb | `preprocessing.py` | Header bound (`"FORENSIC_LIMIT_DIMENSIONS"`, `"FORENSIC_LIMIT_MAX_PIXELS"`) |
| `SEC-F07` | Missing `models/model-lock.json` | `backend.py` | Fails closed (`OfflineModelLockError("MODEL_LOCK_MISSING")`) |
| `SEC-F08` | Unregistered model ID lookup | `backend.py` | Fails closed (`OfflineModelLockError("MODEL_NOT_REGISTERED")`) |
| `SEC-F09` | Missing ONNX file on disk | `backend.py` | Fails closed (`OfflineModelLockError("MODEL_ARTIFACT_MISSING")`) |
| `SEC-F10` | Tampered ONNX bytes (SHA-256 digest mismatch) | `backend.py` | Rejected BEFORE `InferenceSession` (`"MODEL_DIGEST_MISMATCH"`) |
| `SEC-F11` | Tampered ONNX file length (`size_bytes` mismatch) | `backend.py` | Fast-fail prior to hash (`"MODEL_SIZE_MISMATCH"`) |
| `SEC-F12` | Path traversal `../` or absolute `C:/...` in lock (`CWE-22`) | `backend.py` | Blocked (`"MODEL_PATH_TRAVERSAL"`) |
| `SEC-F13` | Sneak `.onnx.data` sidecar when `external_data_used == false` | `backend.py` | Blocked (`"UNEXPECTED_EXTERNAL_DATA"`) |
| `SEC-F14` | Calling research-only `TruFor` without explicit opt-in | `backend.py` | Blocked (`"RESEARCH_ONLY_LICENSE_BLOCKED"`) |
| `SEC-F15` | Non-finite `NaN` / `Inf` tensor outputs from ONNX session | `backend.py` | Rejected (`ForensicInferenceError("NON_FINITE_TENSOR_OUTPUT")`) |
| `SEC-F16` | Malformed model output tensor shape | `backend.py` | Rejected (`ForensicInferenceError("INVALID_OUTPUT_SHAPE")`) |
| `SEC-F17` | Undersized image (`16x16`) passed to deep model / classical `NoiseResidual` | `backend.py`, `noise.py` | Rejected (`"IMAGE_TOO_SMALL"` / `status="UNSUPPORTED"`) |
| `SEC-F18` | `ANALYSIS_FAILED` / `UNSUPPORTED_ASSET` state integrity & overlay safety | `localization.py`, `reporting.py` | Never painted bright green `(0,255,0)`, never sets `VerificationStatus.VALID` or `score=0.0` |
| `SEC-F19` | Zero-pickle runtime (`CWE-502`) & SafeTensors SHA-256 pre-check | `acquire_forensic_models.py`, `.venv` | Runtime `.venv` uses only ONNX Runtime; conversion `.conv_venv` loads SafeTensors strictly |

---

## 2. Sharp-Edges Security Audit Summary

Applying `sharp-edges`:
- **Default License Safety:** `OfflineForensicOnnxBackend(allow_research_models=False)` makes nonprofit-only TruFor inaccessible unless a researcher explicitly passes `allow_research_models=True`.
- **Default Offline Safety:** `ExecutionEnvironment` rejects `mode="offline_strict"` with `network_egress_allowed=True`; `forensic-localization.v1.schema.json` requires `"network_egress_allowed": {"const": false}`.
- **No Trust / Crypto Spoofing:** Both JSON Schema validation and `EvidenceRecord` invariants block `evidence_class="CRYPTOGRAPHIC_FACT"` or `trust_status="TRUSTED_VERIFIED"` from being emitted by passive localization reports.
