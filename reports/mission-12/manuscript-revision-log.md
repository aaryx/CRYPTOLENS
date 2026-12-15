# M12-T39: Manuscript & Benchmark Revision Log

- **Task ID**: `M12-T39`
- **Status**: `COMPLETED` (`[VERIFIED]`)
- **Primary Skills**: `scientific-writing`, `verification-before-completion`, `cryptolens-research-integrity`

Every revision below resulted directly from executable checks or visual PDF/PNG inspection during Mission 12:

| Revision ID | Trigger / Reviewer Point | Root Cause Observed | Change Applied | Verification Evidence |
| --- | --- | --- | --- | --- |
| `REV-01` | Reviewer C (`M12-T23` initial `working_set_mb: 0.0`) | `ctypes.WinDLL('kernel32').GetCurrentProcess()` defaulted to 32-bit `c_int`, truncating 64-bit `HANDLE` `-1` | Set explicit `restype = wintypes.HANDLE`, `argtypes`, nonzero check, plus `512px` vs `2048x1365` TruFor timing in [run_m12_e2e_perf.py](file:///d:/Project/CRYPTOLENS/scripts/run_m12_e2e_perf.py) | Fresh `m12_e2e_perf_and_privacy.json`: baseline `69.68 MiB`, peak `3,818.89 MiB`, unloaded `48.86 MiB` |
| `REV-02` | Reviewer B / Visual PNG Check (`fig2`, `fig3`, `fig6`) | Legends overlapped bars in `fig2` (`0.4127`) & `fig3`; `fig6` missed `512px` TruFor and touched top `ylim` | Repositioned legends cleanly (`upper right`, `center right`, `upper left ncol=2`), added `TruFor 512px`, raised `fig6(b)` ceiling to `4450 MiB` in [generate_m12_figures.py](file:///d:/Project/CRYPTOLENS/scripts/generate_m12_figures.py) | Visual inspection of regenerated PNGs via `read_file` confirms zero overlaps |
| `REV-03` | Reviewer D / Tectonic BibTeX Error (`bbl:16`) | Unescaped `&` in 13 non-URL note/title/booktitle strings inside `research/paper/references.bib` | Escaped non-URL `(?<!\\)&` -> `\&` in [references.bib](file:///d:/Project/CRYPTOLENS/research/paper/references.bib) | `tectonic` runs BibTeX cleanly with zero errors on `main.tex` & `supplementary-material.tex` |
| `REV-04` | Reviewer D / Rendered Page 2 Inspection (`[31? ]`) | Duplicate comma key `ICWSM2026C2PATrust` alongside verified `Trattner2026ICWSM` in `main.tex` line 62 | Removed orphan alias `ICWSM2026C2PATrust` and verified final TeX rerun has zero undefined citations/references | Page-by-page PDF inspection + final TeX log check (`0` undefined refs/citations) |
| `REV-05` | Tectonic Layout Gate (`Overfull \hbox`) | `tab:related_work`, `tab:mvr_comparators`, `tab:cocoglide`, `tab:perf_win32`, `tab:supp_c2pa` exceeded margins | Added `\resizebox` width bounds in [main.tex](file:///d:/Project/CRYPTOLENS/research/paper/main.tex) and [generate_m12_tables.py](file:///d:/Project/CRYPTOLENS/scripts/generate_m12_tables.py); widened `tab:supp_c2pa` to `table*` `\scriptsize` in [supplementary-material.tex](file:///d:/Project/CRYPTOLENS/research/paper/supplementary-material.tex) | Zero `Overfull \hbox` warnings across both compiled PDFs |
| `REV-06` | Placeholder Completion (`E2`, `T23`, `tables_generated`) | Completed empirical prose for `CocoGlide` (`N=120`/`30`) and Win32 perf/memory/privacy once `E2` & `T23` exited 0 | Replaced `% PLACEHOLDER_TABLES_INCLUDE`, `% PENDING_E2_PROSE`, `% PENDING_PERF_PROSE` using exact JSON numbers | [main.pdf](file:///d:/Project/CRYPTOLENS/research/paper/main.pdf) (9 pages, `356.77 KiB`) compiled cleanly |
