# CRYPTOLENS Initial Public-Repository Audit (`M06-P02`)

**Audit Date:** `2026-12-11`  
**Audit Scope:** Full Git history (`47538f7`, `85c98f8..fd4957c`, `de013aa`) + tracked tree (`1,270`+ objects) prior to `aaryx/CRYPTOLENS` push  
**Primary Skills Applied:** `audit-context-building`, `supply-chain-risk-auditor`, `cryptolens-model-governance`, `cryptolens-dataset-governance`, `cryptolens-privacy-engineering`, `gravitas-highstakes`

---

## 1. Secret, Credential, and Binary History Scan (`[VERIFIED]`)

Every blob and commit reachable from `HEAD` (`git rev-list --objects --all`) was scanned prior to push:

| Category Checked | Scope | Observed Result | Disposition |
|---|---|---|---|
| GitHub / API tokens (`gh[pousr]_...`, `AKIA...`) | All historical commits + `HEAD` | **0 real tokens** (1 documentation example `ghp_xxxx` inside `.agents/skills/agentic-actions-auditor/references/vector-f-subshell-expansion.md`) | SAFE |
| Private cryptographic keys (`-----BEGIN ... PRIVATE KEY-----`) | All historical commits + `HEAD` | **0 real private keys** (`1` intentional malformed string `-----BEGIN PRIVATE KEY-----\nINVALID\n-----END PRIVATE KEY-----` in [signing_sidecar_wasm_parity_tests.rs](file:///d:/Project/CRYPTOLENS/crates/cryptolens-fixtures/tests/signing_sidecar_wasm_parity_tests.rs)) | SAFE |
| Virtual envs, Rust `target/`, Node caches (`.venv/`, `.conv_venv/`, `target/`, `node_modules/`, `.env*`) | All historical commits + `HEAD` | **0 objects** in Git history; all ignored in [.gitignore](file:///d:/Project/CRYPTOLENS/.gitignore) | SAFE |
| Neural model weights / checkpoints (`*.onnx`, `*.safetensors`, `*.pt`, `*.pth`, `*.ckpt`) | All historical commits + `HEAD` | **0 binary weight files** tracked in Git (`models/forensics/`, `models/trustmark/`, `third-party/forensic_models/` strictly local & ignored) | SAFE |
| Public test CA certificates (`*.crt`) | `HEAD` | `3` deterministic non-production `*.test` public certificates (`research_ca_public.crt`, `spatial_adv_ca_public.crt`, `spatial_research_ca_public.crt`) containing zero private keys | SAFE |
| Local machine user path strings | `HEAD` + history | Cleaned 1 historical scratch path (`C:\Users\Aaryan Singh\.gemini\...`) from [run_feasibility.py](file:///d:/Project/CRYPTOLENS/experiments/feasibility/run_feasibility.py) line 86 while preserving Git commit authorship (`Rule: preserve existing history, no force-push`). | REMEDIATED IN WORKING TREE |
| Repository `.git` object store size | `git count-objects -vH` | `1,660` loose objects, **`30.26 MiB`** total across Missions 00–05 (`>= 95%` text, code, schemas, reports, and compact synthetic/research fixtures) | PASS |

## 2. Supply-Chain Advisory Transparency

- `cargo-audit` / `cargo-deny` (`deny.toml`) are clean for direct project crates and explicitly retain transitive `RUSTSEC-2023-0071` (`rsa 0.9.10` via `c2pa`), `RUSTSEC-2026-0543` (`chrono 0.4.45`), and `RUSTSEC-2024-0370` (`proc-macro-error 1.0.4`) **unsuppressed** per project security policy.
- External runtime model digests remain pinned in [models/model-lock.json](file:///d:/Project/CRYPTOLENS/models/model-lock.json) for offline user acquisition and are never fetched automatically at runtime or during standard CI.

## 3. Publication Verdict

**VERDICT: SAFE TO PUBLISH** (subject to strict exclusion of `models/`, `third-party/`, `.venv/`, `target/`, and attribution preservation in `LICENSE` + `NOTICE`).
