# Contributing to CRYPTOLENS

Thank you for your interest in CRYPTOLENS, a research-first framework for privacy-preserving digital media provenance verification and tamper localization.

## Research & Engineering Principles

All contributions must adhere to [AGENTS.md](./AGENTS.md), [RESEARCH_CHARTER.md](./RESEARCH_CHARTER.md), and [RESEARCH_ETHICS.md](./RESEARCH_ETHICS.md):

1. **Evidence over claims**: Benchmark numbers, security guarantees, and bug fixes must include reproducible tests and exact observed outputs.
2. **Preserve uncertainty & epistemic separation**: Never average incompatible scores into an "authenticity percentage", equate missing provenance with manipulation, or treat passive heatmaps as cryptographic proof.
3. **Strict license & privacy boundaries**: Never commit private keys, API tokens, personal media, EULA-restricted datasets, or binary model weights (`*.onnx`, `*.safetensors`, `*.pt`, `*.pth`).
4. **No unsafe Rust or unguarded deserialization**: Workspace crates enforce `#![forbid(unsafe_code)]` and `clippy::{unwrap_used,expect_used,panic} = "deny"`. Untrusted pickle loading (`torch.load`) is prohibited in runtime paths.

## Pre-PR Verification Checklist

Before submitting a pull request:

```bash
# Rust checks
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Python reference engine, schemas & differential checks (after release CLI builds)
cargo build --release -p cryptolens-fixtures -p cryptolens-cli
python -m pytest tests -v --cov=cryptolens_ref --cov-branch

# Chromium MV3 extension build & security audit (no CDNs, minimal permissions)
cd web && npm run typecheck && npm run build:extension && npm run audit:extension && node scripts/run_ts_security_tests.mjs && cd ..

# Skill governance check
python scripts/validate_skills.py --check
python scripts/test_skill_activation.py
```

## Pull Request Workflow

1. Fork or create a scoped feature branch from `main`.
2. Fill out the [Pull Request Template](./.github/pull_request_template.md), including affected crates/modules, tests run, and any license or security implications.
3. Do not suppress `cargo audit` or `cargo deny` findings to force green checks; document transitive upstream advisories transparently.
