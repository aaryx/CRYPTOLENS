# CRYPTOLENS Environment Installation Log

- **Date**: 2026-12-07
- **Host**: Windows 11 (`10.0.26300`), PowerShell `5.1.26100.9818`
- **Workspace**: `D:\Project\CRYPTOLENS`

## Chronological Actions Executed

1. **GRAVITAS Repository Inspection & Provisioning**:
   - Cloned `https://github.com/udaysharmadev/Gravitas.git` into temporary scratch directory at commit `91300d175fcd153dd0c085450a6c4edfb41293c2` (MIT License).
   - Copied `gravitas`, `gravitas-highstakes`, `gravitas-python`, `gravitas-typescript` to `%USERPROFILE%\.gemini\antigravity\skills\` (enabling global `/gravitas` slash command without touching `D:\Project\Skills`).
   - Copied `gravitas` and `gravitas-highstakes` into `D:\Project\CRYPTOLENS\.agents\skills\`.
   - Installed `gravitas-4.0.0` Python CLI via `pip install --user --no-deps` (`exit code 0`).
   - Verified via `python .agents\skills\gravitas\scripts\doctor.py` (`gravitas_core_detected: true`, SHA-256 `88a85aeccbd02ac996c45f0e1918b10e1207142f11e120d88a3ab1d0c2b0ead0`) and `python -m gravitas_cli --help` (`exit code 0`).

2. **Project Git & Skill Layer Initialization**:
   - Executed `git -C "D:\Project\CRYPTOLENS" init` (`exit code 0`).
   - Created `.gitignore` excluding `.venv/`, `target/`, `weights/`, `data/raw/`, keys, and binary model files.
   - Cloned and audited 5 upstream skill repositories into scratch (`K-Dense-AI/scientific-agent-skills` @ `06ce43d05936`, `trailofbits/skills` @ `149d7b21f406`, `obra/superpowers` @ `22f0b463e7a5`, `apollographql/apollo-mcp-server` @ `de86cd9041c2`, `anthropics/skills` @ `c82f95bc9d46`).
   - Installed 51 reviewed upstream skills + authored 20 custom `cryptolens-*` skills into `.agents/skills/` and recorded deterministic SHA-256 hashes in `skills.lock.json`.

3. **Project-Local Python Virtual Environment (`D:\Project\CRYPTOLENS\.venv`)**:
   - Created `.venv` using `python -m venv "D:\Project\CRYPTOLENS\.venv"` (Python `3.14.3`).
   - Upgraded `pip` (`25.3 -> 26.3`) inside `.venv`.
   - Installed 17 reviewed research/runtime packages + transitive dependencies (`49` total installed distributions, `exit code 0`): `numpy 2.5.5`, `scipy 1.18.1`, `pandas 3.1.2`, `pillow 13.0.0`, `matplotlib 3.11.2`, `seaborn 0.13.2`, `opencv-python-headless 5.1.0.95`, `scikit-image 0.26.0`, `scikit-learn 1.9.1`, `pytest 9.2.0`, `hypothesis 6.170.32`, `onnx 1.23.2`, `onnxruntime 1.32.0`, `cryptography 51.0.1`, `jsonschema 4.26.0`, `pyyaml 6.0.4`, `requests 2.34.2`.
   - Explicitly deferred PyTorch / CUDA heavyweight packages per Mission 00 Section 8.

4. **System-Wide Privileged Installations NOT Performed**:
   - Did not install Rustup, Visual Studio C++ Build Tools, MiKTeX, Pandoc, Zotero, or repair WSL2 `Debian` without user authorization; exact recovery steps documented in `environment/environment-report.md`.
