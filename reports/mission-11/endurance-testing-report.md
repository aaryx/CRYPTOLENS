# Mission 11 BASTION — Repeated Endurance & OS Memory Report (`M11-T30`)

**Harness:** `scripts/run_m11_differential_and_endurance.py`  
**OS Measurement API:** `Win32 kernel32.K32GetProcessMemoryInfo WorkingSetSize` (`reports/mission-11/endurance-testing-results.json`). *(Initial harness returned `0` due to missing ctypes `restype`/`argtypes`; fixed cleanly and asserted `> 0` before reporting.)*

| Workload Phase | Cycles | Latency (`median` / `max`) | OS Working Set Memory | Leftover Temps |
|---|---:|---|---|---|
| Repeated Image Verifications (`clean.png` / `signed.jpg`) | `40` | `30.19 ms` / `60.34 ms` | Baseline: `83,656,704 B` (`79.78 MiB`) | N/A |
| Bounded Video Verifications (`sample_signed_research_160x120.mp4`) | `10` | `175.67 ms` / `234.47 ms` | Peak: `84,537,344 B` (`80.62 MiB`) | N/A |
| CLI Verify + Bundle Write + Bundle Verify Cycles | `15` | `49.36 ms` median | Final: `84,537,344 B` (**`+0.84 MiB` net delta**) | **`0` `.cryptolens_*` leftovers** |
