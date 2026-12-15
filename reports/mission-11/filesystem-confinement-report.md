# Mission 11 BASTION — Filesystem Confinement & Atomic I/O Report (`M11-T05`, `M11-T08`)

## 1. Bundle Path & File Descriptors (`crates/cryptolens-engine/src/report.rs`)

- **Path Normalization & Confinement (`validate_bundle_rel_path`):**
  - Rejects empty paths, paths > `240` chars, leading/trailing whitespace (`raw != raw.trim()`), `\` backslashes, leading `/`, `:` (Windows drive letters and NTFS Alternate Data Streams `note.txt:ads`), control characters (`ch.is_control()`), Unicode Bidi overrides (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`), Windows reserved filenames (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9` with or without extension), trailing `.` or spaces on path segments, `.` / `..` / prefix / root components, and case-insensitive path collisions (`AUDIT_REPORT.JSON`).
- **Symlink / Reparse Confinement:**
  - `read_confined_regular_file` verifies every path segment via `symlink_metadata`, rejects symlinks and Windows `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`), canonicalizes parent directory to confirm `starts_with(&base_canon)`, and checks regular file length `<= max_bytes` before reading into memory.
  - `write_confined_exclusive` verifies no pre-existing destination exists, checks directory symlinks, writes cleanly with `create_new(true)` (`OpenOptions`), and fails closed instead of overwriting existing bundle directories.

## 2. Creator Output & Model Staging (`creator.rs`, `models.rs`)

- `run_creator_signing_workflow` verifies `input_path` is a non-symlink regular file, refuses any pre-existing `output_path` via `symlink_metadata(output_path).is_ok()` (blocking regular files, symlinks, and hard-link aliases to source), writes to a CSPRNG+PID `.cryptolens_stage_*` file (`create_new(true)`) guarded by `TempFileGuard` RAII cleanup, commits the receipt bundle FIRST, and finalizes `output_path` via `std::fs::hard_link` noclobber (atomic fail-if-exists across Windows & POSIX).
- `provision_verified_local_model` rejects symlink/reparse source & destination paths and stages via unique `create_new(true)` temp files.
- `run_m11_differential_and_endurance.py` confirmed `0` leftover `.cryptolens_*` staging files across `15` CLI bundle workflows.
