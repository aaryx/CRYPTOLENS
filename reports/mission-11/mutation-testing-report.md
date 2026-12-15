# Mission 11 BASTION — Security Mutation Testing Report (`M11-T28`)

**Campaign Harness:** `scripts/run_m11_mutation_campaign.py`  
**Results Ledger:** `reports/mission-11/bastion-mutation-results.json`

## 1. Findings & Evolution Across Campaign Iterations

1. **Iteration 1 (Diagnostic Discovery):**
   - `M11-MUT-02` initially **SURVIVED** because `cli_acceptance_tdd.rs` tested `verify-bundle --require-signature` ONLY after corrupting `audit_report.html` (where `all_artifact_hashes_valid` had already failed!). Moving `--require-signature` check ahead of HTML corruption in `cli_acceptance_tdd.rs` fixed this real end-to-end test gap.
   - `M11-MUT-01` (redundant `!manifest.artifacts.is_empty()` tail check) showed subsumption under defense-in-depth (`has_audit_json` + `has_audit_html`); refined `M11-MUT-01` to target `report_digest_valid` canonical digest verification alongside adding an explicit stale `audit_report_digest` regression test in `bastion_p0_tdd.rs`.
2. **Iteration 2 (`M11-MUT-10` Survivor Analysis):**
   - `M11-MUT-10` (removing line-220 traversal check in `OfflineForensicOnnxBackend`) initially **SURVIVED** (`11/12`) because `resolved.relative_to(self.project_root)` caught `"../outside.onnx"` cleanly via defense-in-depth — exposing that internal dot-dot segments (`"models/../inside_dotdot.onnx"`) and empty `""` paths were not tested explicitly! Adding those exact edge assertions to `test_m11_bastion_security_and_properties.py` resolved the gap.
3. **Final Verification Run (`2026-12-15T05:06:13Z`):** **`12 / 12` (`100.0%`) security mutants KILLED, `0` surviving.**

| Mutant ID | File | Mutated Security Control | Outcome |
|---|---|---|---|
| `M11-MUT-01` | `crates/cryptolens-engine/src/report.rs` | Bypass canonical `report_digest_valid` verification | **KILLED (`rc=101`)** |
| `M11-MUT-02` | `crates/cryptolens-cli/src/main.rs` | Omit `!out.policy_satisfied` from `verify-bundle` non-zero exit | **KILLED (`rc=101`)** |
| `M11-MUT-03` | `crates/cryptolens-engine/src/report.rs` | Disable `:` ADS / drive prefix rejection in `validate_bundle_rel_path` | **KILLED (`rc=101`)** |
| `M11-MUT-04` | `crates/cryptolens-engine/src/report.rs` | Ignore `signed_es256_report_attestation` with missing signature | **KILLED (`rc=101`)** |
| `M11-MUT-05` | `crates/cryptolens-engine/src/verify.rs` | Revert unexecuted `proactive_watermarks.status` back to `"missing"` | **KILLED (`rc=101`)** |
| `M11-MUT-06` | `crates/cryptolens-engine/src/creator.rs` | Bypass pre-existing destination & hard-link alias refusal | **KILLED (`rc=101`)** |
| `M11-MUT-07` | `crates/cryptolens-engine/src/creator.rs` | Bypass P-256 key vs leaf cert SPKI match check | **KILLED (`rc=101`)** |
| `M11-MUT-08` | `crates/cryptolens-video/src/temporal_commit.rs` | Bypass sequential `frame_index` check on untrusted bundle | **KILLED (`rc=101`)** |
| `M11-MUT-09` | `web/src/extension_background.ts` | Permit `data:image/svg+xml` in MV3 right-click handoff | **KILLED (`rc=1`)** |
| `M11-MUT-10` | `src/cryptolens_ref/forensics/backend.py` | Bypass explicit traversal/dot-dot validation on model path | **KILLED (`rc=1`)** |
| `M11-MUT-11` | `src/cryptolens_ref/video/decoder.py` | Bypass forbidden protocol URI prefix rejection | **KILLED (`rc=1`)** |
| `M11-MUT-12` | `web/extension-dist/manifest.json` | Inject forbidden `<all_urls>` `host_permissions` | **KILLED (`rc=1`)** |
