## Summary
<!-- Describe the Mission/Task scope, motivation, and exact technical changes. -->

## Related Specifications / Reports
<!-- Link relevant ADRs, schemas, or reports. -->

## Verification Checklist
- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes (state exact test count)
- [ ] `pytest tests --cov=cryptolens_ref --cov-branch` passes (note any skipped model-dependent tests)
- [ ] `python scripts/validate_skills.py --check` and `python scripts/test_skill_activation.py` pass
- [ ] No secrets, private media, private keys, or binary model weights (`*.onnx`, `*.safetensors`, `*.pt`) committed
- [ ] Security advisories (`cargo audit` / `cargo deny`) reviewed without silent suppression

## Research & Integrity Confirmation
- [ ] Uncertainty, missing provenance, and passive forensic scores remain explicitly typed (`NO_PROVENANCE != TAMPERED`, `HEATMAP != PROOF`)
