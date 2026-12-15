# Mission 11 BASTION — Build Provenance & SPDX SBOM Report (`M11-T33`, `M11-T34`)

**SBOM Output:** `reports/mission-11/sbom-spdx-2.3.json` (`434` PURL-indexed packages: `377` Cargo + `41` npm + `16` PyPI).  
**Provenance Record:** `reports/mission-11/build-provenance-manifest.json` (`cryptolens.build_provenance.v1`).  
**Packaging Script:** `scripts/package_m11_release.py` -> `dist/bastion-v0.3.0-preview/` (with SHA-256 checksums in `SHA256SUMS.txt`).

## Honest Build Provenance Statement

- Packaged extension ZIP archives use fixed deterministic ZipInfo timestamps (`(2026, 12, 15, 0, 0, 0)`) and sorted lexicographic file ordering.
- **Bit-for-bit cross-machine reproducibility of native Rust binaries is explicitly set to `bit_for_bit_reproducibility_claimed: false`** because standard Windows/MSVC + host Cargo toolchain builds embed toolchain/path metadata unless hermetically containerized. Exact cryptographic hashes are instead published per staged build artifact in `SHA256SUMS.txt`.
- GitHub Actions builds additionally upload SPDX SBOMs via `anchore/sbom-action` in `.github/workflows/security.yml`.
