# CRYPTOLENS — Mission 07 Linux CI Remediation Report (`M08-T02`)

**Failing Run Investigated:** GitHub Actions `CI` Run [`49080165407`](https://github.com/aaryx/CRYPTOLENS/actions/runs/49080165407)  
**Primary Skills Applied:** `systematic-debugging`, `differential-review`, `test-driven-development`, `cryptolens-reproducibility`, `verification-before-completion`  
**Task Status:** **`PASS [VERIFIED LOCALLY; REMOTE CI RE-VERIFY PENDING PUSH]`**

---

## 1. Exact Failing Log Diagnosis

In GitHub Actions run `49080165407`:
- **`Build & Test (windows-latest)`**: Passed.
- **`Build & Test (ubuntu-latest)`**: Failed in step `Validate JSON schemas and run Python + differential suite (explicit skip reporting)` with **`547 passed, 24 skipped, 1 failed`**.

Exact failing test from `gh run view 49080165407 --log-failed`:
```text
FAILED tests/test_m07_benchmark_and_stats_integrity.py::test_frozen_protocol_sha_matches_calibration_m06_v2
AssertionError: assert 'f2576ceb823f2e02158fcf3ab462c11b89274bc9bab6d210e147eba9a5f8c3ab' == '90233673e42ef7add557e8fc57e5a6960631cabbb9600ed58acb75cea3592ad5'
```

*(Note: `24 skipped` on Ubuntu CI is expected behavior for optional local non-committed `models/*.onnx` and `data/raw/m07_*` tests.)*

---

## 2. Root-Cause Verification

Running `git ls-files --eol` and binary inspection against `experiments/forensics-benchmark/frozen_calibration_m06_v2.json` confirmed:
1. Git index stores `frozen_calibration_m06_v2.json` with `LF` (`i/lf`), while Windows `core.autocrlf=true` checked out `CRLF` (`w/crlf`, `2,398` bytes).
2. Hashing raw bytes on Windows yielded `90233673e42ef7add557e8fc57e5a6960631cabbb9600ed58acb75cea3592ad5` (recorded in `frozen_protocol.json`), whereas Ubuntu checked out `i/lf` directly (`\n`), yielding `f2576ceb823f2e02158fcf3ab462c11b89274bc9bab6d210e147eba9a5f8c3ab`.
3. Meanwhile, both line-ending encodings parse to the exact same semantic JSON and match the platform-invariant embedded digest `"sha256:2ad5adb8a1dbd11c0dfc9cb078074ef92fa367caed6487df1814a4ee61a28ee8"`.
4. Audited all other `read_bytes()` / `sha256` calls across `tests/*.py`: `test_sealed_predictions_hash_lock_verified` (`frozen_protocol.json` is `i/lf w/lf`) and media fixtures (`.jpg`/`.png`, binary unaffected by autocrlf) had no OS line-ending drift.

---

## 3. Root-Cause Fix & Regression Tests (`tests/test_m07_benchmark_and_stats_integrity.py`)

Rather than weakening assertions, disabling the test, or mutating the sealed `experiments/mission-07/config/frozen_protocol.json` (which would invalidate `sealed_predictions_v1.lock.json`'s `c1af751d...` hash lock), `test_frozen_protocol_sha_matches_calibration_m06_v2` was updated cleanly to verify **both canonical encodings** on every OS:
- Canonical `CRLF` form (`\n` -> `\r\n`) MUST equal `frozen_protocol.json`'s recorded `file_sha256` (`90233673...`).
- Canonical `LF` form (`\r\n` -> `\n`) MUST equal `f2576ceb823f2e02158fcf3ab462c11b89274bc9bab6d210e147eba9a5f8c3ab`.
- Embedded canonical digest `config_sha256` MUST equal `sha256:2ad5adb8...`.

Added dedicated regression test `test_frozen_calibration_hash_invariant_across_crlf_and_lf` proving deterministic parity across simulated Linux LF and Windows CRLF checkouts.

**Local Re-Verification:**
`.\.venv\Scripts\python.exe -m pytest tests/test_m07_benchmark_and_stats_integrity.py -v` -> **`67 passed` (`0 failed`, `3.48s`)**.
