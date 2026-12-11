# Initial GitHub Publication Report — Phase A (`M06-P01`–`M06-P05`)

**Repository:** `https://github.com/aaryx/CRYPTOLENS`  
**Authorized Account:** `aaryx` (`Aaryan Singh`)  
**Phase A Terminal Remote Commit Pushed:** `a8ded0759a66633b1dab99e2c74211d94bdcffc8` (`origin/main`)

---

## 1. Non-Destructive History Reconciliation & Initial Push Sequence

Preserved GitHub's initial Apache-2.0 `LICENSE` root commit (`47538f74086ba00f8f3abf88cbafa6e2b7c91778`) alongside local Missions 00–05 commits (`85c98f8..fd4957c`) without history rewriting (`git push --force` never used):

| Commit | Summary | Purpose |
|---|---|---|
| `de013aa` | Merge initial Apache-2.0 `LICENSE` commit (`47538f7`) into local research history | Non-destructive reconciliation (`M06-P01`) |
| `ced284a` | Publication security/licensing audit & scratch-path redaction (`reports/publication/`) | Secret/weight/dataset boundary clearance (`M06-P02`) |
| `195dfa3` | Root `README.md`, `NOTICE`, `CITATION.cff`, `CONTRIBUTING.md`, `CHANGELOG.md`, updated `SECURITY.md` & `AGENTS.md` | Complete open-source & scientific documentation (`M06-P03`) |
| `6a6f797` | SHA-pinned `.github/workflows/{ci,security,fuzz,reproducibility}.yml`, templates & `CODEOWNERS` | Automated CI, Security, Linux libFuzzer & Reproducibility gates (`M06-P04`) |
| `74b9bdd` | Cross-platform differential test paths & explicit CI skips when optional `.onnx` absent | Linux runner parity remediation (`M06-P05`) |
| `a8ded07` | Remove duplicate step in `ci.yml` | Clean workflow stabilization |

---

## 2. Live GitHub Actions Findings & Remediations Triggered in Phase B

1. **`Reproducibility` (`48809195695`, `48811152994`):** **`success`** — Offline pilot corpus deterministic reconstruction and SHA-256 verification passed.
2. **`Fuzz` (`48809195611`):** **`success`** — All 5 Rust `libFuzzer` harness targets compiled and executed clean bounded runs on Linux nightly.
3. **`CI` (`48811152717`):**
   - `Linux Rust Coverage (llvm-cov)`: **`success`**.
   - `Build & Test (ubuntu-latest)`: Rust formatting, clippy, workspace tests, release CLI build, and Python editable install all passed (`success`), failing solely on `validate_skills.py --check` due to Windows CRLF vs Linux LF line endings inside `.agents/skills/` changing SHA-256 hashes. **Remediated in Phase B:** Added deterministic normalized LF directory hashes (`sha256_dir_lf`) to `scripts/validate_skills.py` and `skills.lock.json`.
4. **`Security` (`48811152987`):**
   - `Cargo Deny`: **`success`**.
   - `Generate SPDX SBOM`: **`success`**.
   - `Cargo Audit`: Expected **`failure`** documenting unsuppressed upstream advisories (`RUSTSEC-2023-0071`).
   - `Repository Secret & Boundary Audit`: Flagged a single example string literal (`PRIVATE KEY` header text inside `reports/publication/initial-publication-audit.md` documentation). **Remediated in Phase B:** Replaced prose literal so the automated scanner catches only real private-key material.
