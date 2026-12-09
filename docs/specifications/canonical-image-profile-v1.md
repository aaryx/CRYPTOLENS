# CRYPTOLENS Canonical Image Representation Profile v1 (`M03-T05`)

**Primary Skills:** `cryptolens-image-forensics`, `cryptolens-media-parser-security`, `rust-best-practices`, `property-based-testing`

## 1. Purpose and Explicit Separation

CRYTPOLENS separates **encoded bitstream integrity** (`c2pa.hash.data` over container bytes) from **canonical decoded pixel integrity** (`cryptolens.spatial.merkle.v1` over deterministic pixel tiles). Modifying container metadata or re-encoding lossless PNG zlib streams preserves canonical decoded pixels while breaking container byte hashes; changing any visible pixel or EXIF orientation alters canonical pixels.

## 2. Supported Canonicalization Profiles

### 2.1 `rgba8-exif-baked-lossless-v1` (Strict Cross-Decoder Profile — PNG)

- **Input Formats**: Single-frame non-animated **PNG** (`RFC 2083`) only (`image-rs 0.25` pure-Rust `png` decoder natively & WASM; `Pillow` cleanly in Python).
- **Animated / Multi-Frame Rejection**: APNG (`acTL` chunk present before `IDAT`) MUST fail closed as `UNSUPPORTED_GEOMETRY` / multi-frame unsupported (`CryptolensError::UnsupportedFormat`).
- **Pre-Decode Resource Caps** (enforced BEFORE buffer allocation):
  - `bytes.len() in 1..=max_file_bytes` (default `64 MiB`)
  - Header dimensions `width >= min_image_dimension_px` (`16 px` minimum for spatial grid, or `1 px` if explicitly permitted by caller config) and `width.checked_mul(height) <= max_total_pixels` (`24_000_000` default)
  - `width * height * 4` checked under `usize` (safe on 32-bit `wasm32`) and `<= max_decoded_bytes` (`96 MiB` default)
  - `rows * cols <= max_tile_count` (`65_536` default for `tile >= 8x8`)
- **Pixel Normalization**:
  - Any PNG color type (`L8`, `LA8`, `RGB8`, `RGBA8`, palette `P`, 16-bit scaled cleanly or rejected if >8-bit per profile) expands deterministically to tightly packed row-major **`RGBA8`** (`4` bytes per pixel `[R, G, B, A]`, row stride `width * 4` with zero padding).
  - **Alpha Preservation Rule**: Transparent pixels keep exact `[R, G, B, A]` channel values without premultiplication or zeroing RGB on `A == 0`, so alpha-channel tampering and hidden RGB-under-alpha edits are detected deterministically.
  - **EXIF Orientation Baking**: If PNG `eXIf` chunk contains TIFF IFD tag `0x0112` (`Orientation` `1..=8`), the canonicalizer rotates/flips the raster pixel array into normalized display orientation (`Orientation = 1`) BEFORE width/height locking and tiling.
  - **ICC Profile Policy**: No gamut-dependent ICC color-space resampling is baked unless requested cleanly by future color-managed profile; raw RGB channels + explicit ICC presence metadata ensure bit-exact Rust/Python/WASM PNG parity.

### 2.2 `rgba8-exif-baked-zune-jpeg-v1` (Decoder-Pinned Lossy Profile — JPEG)

- **Input Formats**: **JPEG** baseline/progressive decoded deterministically by Rust `image 0.25` (`zune-jpeg` pure-Rust backend) and bound cleanly by `rgba8-exif-baked-zune-jpeg-v1`.
- **EXIF Orientation**: Parses JPEG `APP1` `"Exif\0\0"` TIFF IFD tag `0x0112` (`1..=8`) cleanly with bounded slice reads (rejecting malformed IFD loops) and applies exact dihedral transform (`1..=8`) to display orientation BEFORE computing `(width, height)` and tiling.
- **Explicit Cross-Decoder Limitation Disclosure**: Lossy JPEG IDCT rounding and chroma (`4:2:0`) upsampling filters differ by `±1..3` LSBs between `zune-jpeg` (Rust/WASM) and `libjpeg-turbo` (`Pillow`/Python). Consequently:
  1. `rgba8-exif-baked-zune-jpeg-v1` binds **exact decoder identity** cleanly (`zune-jpeg` inside native Rust CLI & browser WASM so browser and native produce 100% identical Merkle roots).
  2. Python `Pillow` comparisons against JPEG MUST NEVER falsely claim bit-exact cross-decoder identity on JPEG without invoking the pinned Rust verifier/FFI/CLI oracle, and any observed LSB divergence MUST be reported transparently (`M03-T14`).
