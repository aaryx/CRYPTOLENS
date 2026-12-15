# Mission 11 (`BASTION`) Pre-Mutation Baseline Verification (`M11-T02`)

- **Verified Timestamp (UTC):** 2026-12-15T04:26:40Z
- **Git State:** `main...origin/main` (`4ef8b26e32e42c89cf9c969d5aa87ba5ba5216bc`), clean working tree
- **Authenticated GitHub Account:** `aaryx` (`https://github.com/aaryx/CRYPTOLENS.git`)
- **Platform:** Windows 11 (`win32`)

## Toolchain & Runtime Versions

| Tool | Observed Baseline Version |
|---|---|
| `rustc` / `cargo` | `1.100.1 (20ddd0171 2026-11-25)` / `1.100.1 (3acc79c0c 2026-11-05)` |
| `wasm-pack` | `0.15.1` |
| `Node.js` | `v24.14.1` |
| `Python` | `3.14.3` (`.venv`, `pip check`: `No broken requirements found`) |
| `Playwright Chromium` | Local `chromium-1259` (`chrome.exe`, launched cleanly with `--headless=new` MV3 E2E) |

## Baseline Test, Coverage, Skill & Lock Results

| Check | Baseline Result | Notes |
|---|---|---|
| `cargo test --workspace -q` | **`239` passed, `0` failed** | Across 8 workspace crates |
| `pytest tests -rs -q --cov=cryptolens_ref --cov-branch` | **`604` passed, `0` failed, `0` skipped** | `89%` combined branch coverage (`5,007` stmts, `1,768` branches) |
| Combined Automated Suite | **`843` Rust + Python tests passed** | Plus `5/5` TS security checks & `37`-file MV3 audit |
| `web/scripts/run_mv3_extension_e2e.mjs` | **PASS** | `external_requests_count: 0`, `extension_id: dlodakbdhppbkhobpbmmcpgcfhjfpnla`, `4` screenshots verified |
| `scripts/validate_skills.py --check` | **`71/71` PASS** | `1` pre-existing upstream link warning on `writing-skills` |
| `scripts/test_skill_activation.py` | **`12/12` PASS** | Zero regressions |
| `cargo deny check licenses bans sources` | **PASS** | `bans ok, licenses ok, sources ok` |
| `cargo audit --json` | **`1` vuln + `2` unmaintained** | `RUSTSEC-2023-0071` (`rsa 0.9.10`), `RUSTSEC-2026-0543` (`chrono 0.4.45`), `RUSTSEC-2024-0370` (`proc-macro-error 1.0.4`); DB `1650` advisories (`2026-12-14`) |
| Frozen Research Locks | **Intact** | M07 `frozen_config_sha256: c1af751d5cc2d4705aa6f5c9ecc0740fe3b83ae65d2d3d29bb0839ba2190b20e`, M09 `protocol_sha256: sha256:14c20ca299501f38118f12696dacb6f1fd20eb660510491dc6d1dbc5b3844e7e` |
| Local ONNX Model Digests | **Verified** | `trustmark-q-encoder` (`17,312,208 B`, `19b3d1b2...`), `decoder` (`47,401,222 B`, `ee3268f0...`), `trufor` (`275,707,211 B`), `safire` (`372,244,497 B` / `16,483,491 B`) |
| Staged Release Artifact Checksums (`dist/prism-v0.3.0-preview/SHA256SUMS.txt`) | **Verified** | `cryptolens-mv3-extension-v0.3.0-preview.zip`: `79f30b7c...`; `cryptolens-win32-v0.3.0-preview.exe`: `de8fd472...` |
