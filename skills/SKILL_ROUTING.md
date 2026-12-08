# CRYPTOLENS Skill Routing Constitution

Every task category in CRYPTOLENS maps deterministically to mandatory local skills under `.agents/skills/<skill-name>/SKILL.md`. Load only the skills required for the active task; check `skills/SKILL_REGISTRY.md` and `skills.lock.json` to confirm installation status and provenance before reading.

## Task-to-Skill Mandatory Routing Table

| Task Category | Mandatory Installed Skills | Notes / Unavailable Capabilities |
|---|---|---|
| **Literature research** | `literature-review`, `research-lookup`, `citation-management`, `cryptolens-research-integrity` | External academic APIs optional (`research-lookup` OpenRouter key not configured; use direct OpenAlex/Crossref/arXiv/web) |
| **Research novelty evaluation** | `scientific-critical-thinking`, `scientific-brainstorming`, `hypothesis-generation`, `cryptolens-research-integrity` | Pair with `cryptolens-spatial-integrity` for spatial proof overlap |
| **Cryptographic design** | `cryptolens-applied-cryptography`, `cryptolens-pki-trust-policy`, `sharp-edges`, `constant-time-analysis` | Check `wycheproof` for edge-case test vectors |
| **C2PA implementation** | `cryptolens-c2pa-provenance`, `cryptolens-pki-trust-policy`, `rust-best-practices`, `property-based-testing` | Pair with `cryptolens-media-parser-security` for JUMBF bounds |
| **Region-level proofs** | `cryptolens-spatial-integrity`, `cryptolens-applied-cryptography`, `property-based-testing` | Must explicitly distinguish exact vs. perceptual matching |
| **Image localization** | `cryptolens-image-forensics`, `cryptolens-tamper-localization`, `cryptolens-model-governance` | Respect non-commercial checkpoint licenses |
| **Watermarking** | `cryptolens-watermarking`, `cryptolens-adversarial-testing`, `cryptolens-model-governance` | Separate proactive vs. passive assumptions |
| **Evidence fusion & policy** | `cryptolens-evidence-fusion`, `cryptolens-evidence-reporting`, `scientific-critical-thinking` | No arbitrary linear score averaging |
| **Statistical evaluation** | `experimental-design`, `statistical-analysis`, `statistical-power`, `cryptolens-reproducibility` | Pair with `exploratory-data-analysis` & `cryptolens-dataset-governance` |
| **Rust implementation** | `rust-best-practices`, `test-driven-development`, `rust-review`, `verification-before-completion` | Also consult `gravitas` invariants (`audit-context-building` for audits) |
| **Parser security & fuzzing** | `cryptolens-media-parser-security`, `cargo-fuzz`, `harness-writing`, `address-sanitizer` | `cargo-fuzz` requires Linux/WSL2 (not native Windows MSVC) |
| **Browser inference & MV3** | `cryptolens-wasm-webgpu`, `cryptolens-onnx-inference`, `cryptolens-browser-security`, `cryptolens-privacy-engineering` | Verify real WebGPU adapter vs. CPU fallback |
| **Supply-chain & dependency audit** | `supply-chain-risk-auditor`, `cryptolens-model-governance`, `cryptolens-dataset-governance` | `insecure-defaults` unavailable as Agent Skill (Claude Code plugin only) |
| **Release & diff verification** | `verification-before-completion`, `differential-review`, `cryptolens-reproducibility` | Require fresh post-edit validator PASS |
| **Scientific manuscript** | `scientific-writing`, `citation-management`, `peer-review`, `cryptolens-research-integrity` | Pair with `scientific-visualization` for figures |
| **Skill creation & updates** | `skill-creator`, `writing-skills`, `verification-before-completion` | Must pass `scripts/validate_skills.py` |

## Unavailable / Non-Skill Upstream Items (Explicit Disclosure)

1. `insecure-defaults` (`trailofbits/skills` `plugins/insecure-defaults`): Upstream provides a Claude Code plugin/command (`commands/audit.md` + `workflows/audit.js`) rather than an `agentskills.io`-compliant `SKILL.md`. Do not claim `insecure-defaults` as an installed Agent Skill; manually consult threat/security checklists or adapt into a reviewed skill in a future mission if needed.
2. `static-analysis` & `testing-handbook-skills` (`trailofbits/skills`): Upstream container plugins expanded into their concrete `SKILL.md` member skills (`codeql`, `sarif-parsing`, `semgrep`, `cargo-fuzz`, `libfuzzer`, `harness-writing`, `fuzzing-dictionary`, `coverage-analysis`, `address-sanitizer`, `wycheproof`, `constant-time-testing`, `ossfuzz`).

## Conflict & Fallback Rules

- **Workspace-local priority**: Project skills in `.agents/skills/` take precedence over global skills (`D:\Project\Skills` or `~/.gemini/antigravity/skills/`).
- **No silent substitution**: If a specialized skill is blocked or requires unavailable runtime tools (e.g., `cargo-fuzz` on native Windows), report `BLOCKED` or `PLATFORM_LIMITED` and route execution to WSL2/Linux.
