# Mission 10 PRISM — Packaging and License Boundary Report (`M10-T38`)

- **Generated (UTC):** 2026-12-14T16:34:32.153408+00:00
- **Release Identifier:** `v0.3.0-preview` (research-preview prototype; `publish = false`)
- **Staging Directory (gitignored):** `dist/prism-v0.3.0-preview/`
- **Extension Zip Entries Audited:** 37 files (0 forbidden weights, 0 private key headers)

## Staged Artifact SHA-256 Inventory

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `cryptolens-mv3-extension-v0.3.0-preview.zip` | 26,160,195 | `79f30b7ce320b003496b2dcdb40d96ccae7be9efd6839c3c64061fe530780105` |
| `cryptolens-win32-v0.3.0-preview.exe` | 17,744,896 | `de8fd472e003ce1edf7ff53669fb4bcfcb7c8d87914181a4d83638b94e611cb9` |
| `INSTALL.md` | 1,883 | `bb5ae8cd7e155940db34ed14825a39ea67e5e2b737de5f921bcbe1aec4feddd7` |
| `LICENSE` | 11,558 | `1eb85fc97224598dad1852b5d6483bbcf0aa8608790dcc657a5a2a761ae9c8c6` |
| `NOTICE` | 2,658 | `351558ac4275c4c632a95292b706ff712ca101df17b4b0de373c908230769243` |
| `SECURITY.md` | 2,675 | `1f83173767d13b1250e9a04c89965c74dbb67be0f6a3d98a065cf44caa93ef4a` |
| `THIRD_PARTY_NOTICES.md` | 2,926 | `fa9466efa669f6252ca52b511f20d662823974d3b78f7bcc281cc0b720065bbf` |

## Excluded Assets & Distribution Boundaries

- **Binary Neural Weights:** Excluded (`*.onnx`, `*.pth`, `*.safetensors` = `0` files packaged). TruFor remains `RESEARCH_ONLY_UNAUDITED` and non-redistributable.
- **GPL/LGPL Codecs:** Zero FFmpeg/PyAV binaries bundled inside CLI or extension packages; host `ffmpeg` probed opt-in only with zero-network protocol allowlisting.
- **Secrets & Private Keys:** Zero `*.pem` / `*.key` test or signing keys included in release ZIPs or binary distribution.
- **Cargo Registry Status:** New crates (`cryptolens-engine`, `cryptolens-cli`) carry `publish = false`; existing workspace crates retain audited MIT/Apache-2.0 compatible licensing.
