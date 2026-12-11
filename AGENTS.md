# AGENTS.md — CRYPTOLENS Agent Constitution

**Project:** CRYPTOLENS — *A Privacy-Preserving Hybrid Framework for Digital Media Provenance Verification and Tamper Localization Using Applied Cryptography and Computer Vision*  
**Lead Researcher:** Aaryan Singh  
**Philosophy:** *Never assume authenticity. Establish evidence, verify integrity and communicate uncertainty.*

## Mandatory Mission Startup Protocol

Every future CRYPTOLENS mission MUST begin by explicitly recording:
1. **Mission identifier** (e.g., `Mission 01`)
2. **Task classification** (see `skills/SKILL_ROUTING.md`)
3. **Required skill names** resolved to actually installed skill identifiers
4. **Resolved local skill paths** under `.agents/skills/<name>/SKILL.md`
5. **Upstream repository references** from `skills.lock.json`
6. **Confirmation that each relevant `SKILL.md` was read** (progressive disclosure: load only relevant skills, never dump the entire library)
7. **Applicable skill requirements** for the mission
8. **Known tool and environment limitations** (consult `environment/compatibility-matrix.md`)

Do not pretend to have loaded a skill. Do not silently substitute a generic skill for a specialized requirement. If a required skill is missing, check `D:\Project\Skills`, check pinned upstream sources, validate before installation, and report any unavailable capability explicitly.

## GRAVITAS Operating Invariants

1. **Ground before mutating**: Read target files, tests, and callers before editing.
2. **Stay in declared scope**: Never modify unrelated repositories (`AEGIS`, `Butterfly`, `KERNVEIL`, `CodeRecaller`, or central skills in `D:\Project\Skills`).
3. **Evidence before claims**: Every completion or verification claim requires fresh command output or read-file evidence observed in the active session (`verification-before-completion`).
4. **Never exact-retry a failure**: Change diagnosis, context, or strategy before retrying.
5. **Mark uncertainty honestly**: Distinguish `[VERIFIED]`, `[HYPOTHESIS]`, `[PROPOSAL]`, and `[UNVERIFIED]`.

## Twenty Permanent Operating Rules

1. **Rule 1:** Research before implementation.
2. **Rule 2:** Explicitly activate the required skills for each task.
3. **Rule 3:** Preserve upstream skill provenance (`skills.lock.json`).
4. **Rule 4:** Evidence before claims.
5. **Rule 5:** Never fabricate citations, papers, or benchmark numbers.
6. **Rule 6:** Never treat a valid signature as proof of real-world authenticity.
7. **Rule 7:** Missing provenance is not evidence of manipulation.
8. **Rule 8:** A forensic heatmap is not cryptographic proof.
9. **Rule 9:** Exact integrity and perceptual similarity must remain separate.
10. **Rule 10:** Do not invent cryptographic primitives.
11. **Rule 11:** Prefer local and privacy-preserving execution.
12. **Rule 12:** Use testable and reproducible experimental procedures.
13. **Rule 13:** Preserve negative and contradictory results.
14. **Rule 14:** Review code, model, and dataset licenses independently.
15. **Rule 15:** Do not claim novelty without prior-art analysis.
16. **Rule 16:** Do not use arbitrary detector-score averaging.
17. **Rule 17:** Practice bounded parsing and resource management.
18. **Rule 18:** Pin reviewed dependencies and model artifacts (SHA-256).
19. **Rule 19:** Do not make unsupported production-readiness claims.
20. **Rule 20:** Do not proceed into unauthorized future missions.

## Permanent GitHub Publication Policy

1. Inspect local and remote Git state before starting (`git status`, `git ls-remote`, `gh auth status`).
2. Verify the authorized target repository (`aaryx/CRYPTOLENS`) and authenticated GitHub account (`aaryx`); never invent author emails, impersonate accounts, or rewrite history destructively.
3. Implement the mission and run all applicable Rust, Python, schema, parity, mutation, and skill validation gates.
4. Audit repository history and tracked trees for secrets, private keys, personal paths/media, binary weights, and license boundaries (`reports/publication/`).
5. Update `README.md`, Mermaid diagrams, `CHANGELOG.md`, `NOTICE`, `CITATION.cff`, and research documentation using verified numbers only.
6. Create descriptive, logically scoped commits preserving historical mission provenance.
7. Push authorized publication-safe commits using standard fast-forward / non-destructive Git workflows (`never --force`, never bypass branch protections).
8. Verify remote commit hashes match local `HEAD` and `origin/main`.
9. Inspect GitHub Actions workflow runs and report exact commit URLs and CI statuses (including disclosed upstream advisories or skipped optional tests).
10. Document remaining research/security blockers transparently and never claim verified publication until remotely observed.
