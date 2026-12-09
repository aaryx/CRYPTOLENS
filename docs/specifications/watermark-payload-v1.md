# CRYPTOLENS Watermark Payload & Reference Identifier Protocol (`v1`, `M04-T05`)

**Primary Skills:** `cryptolens-watermarking`, `cryptolens-applied-cryptography`, `cryptolens-evidence-fusion`  
**Supporting Skills:** `property-based-testing`, `gravitas-highstakes`

## 1. Raw vs. Effective Application Payload Capacity

TrustMark Variant `Q` provides **100 raw neural latent bits** per `256x256` normalized tile/pass. After subtracting TrustMark's 4-bit version framing (`0..3`) and BCH ECC parity overhead, actual usable application bit capacities are:

| TrustMark Schema ID | ECC Mode | Max Bit Flips ($t$) | BCH Parity Bits | Total Application Bits | CRYPTOLENS Bit Allocation (`payload_ver` / `ns_id` / `locator`) |
|---|---|---|---|---|---|
| **`1` (`BCH_5`, Default)** | `t=5` | `5` bits | `35` bits | **`61` bits** | **`4`-bit version (`0001`) + `9`-bit namespace (`0..511`) + `48`-bit CSPRNG locator** |
| `0` (`BCH_SUPER`, High-Noise Fallback) | `t=8` | `8` bits | `56` bits | `40` bits | `4`-bit version (`0001`) + `4`-bit compact namespace (`0..15`) + `32`-bit CSPRNG locator |
| `2` (`BCH_4`, Higher Capacity) | `t=4` | `4` bits | `28` bits | `68` bits | `4`-bit version + `16`-bit namespace + `48`-bit CSPRNG locator |
| `3` (`BCH_3`, Max Density) | `t=3` | `3` bits | `21` bits | `75` bits | `4`-bit version + `11`-bit namespace + `60`-bit CSPRNG locator |

For classical baseline (`cryptolens-dct-qim-v1`), CRYPTOLENS packs the exact same `61`-bit binary header/locator (`protocol_version` `4b` + `namespace_id` `9b` + `locator` `48b` = `61` bits; no neural ECC assumed unless explicitly wrapped).

## 2. Explicit Non-Cryptographic Locator Semantics

- A **48-bit (or 32-bit) CSPRNG locator** is strictly a **short lookup locator**, NOT a collision-resistant SHA-256 hash or digital signature. Full 256-bit SHA-256 digests (`256 > 100`) cannot fit inside 100 raw latent bits.
- Birthday collision bound at $48$ bits: for $N = 10{,}000$ registered images, collision probability $p \approx \frac{N^2}{2^{49}} \approx 1.78 \times 10^{-7}$. At $32$ bits (`BCH_SUPER`), $p \approx \frac{N^2}{2^{33}} \approx 1.16 \times 10^{-2}$, making collision resistance insufficient without signed registry disambiguation!
- **Protocol Mandates:**
  1. Payload version bits outside supported `{1}` MUST fail closed (`UNSUPPORTED` version).
  2. Reserved namespace ID `0` (`0x000`) is forbidden for operational issuance (reserved for negative/unassigned sentinels).
  3. Registry keys combine `(protocol_version, namespace_id, locator_hex, schema_id)` and strictly bind to `reference_asset_sha256` (`sha256:<64-hex>`), `manifest_sha256`, optional `spatial_commitment_root`, and an authenticated provenance manifest blob (`c2pa_manifest_ref` / signed JSON receipt).
  4. Duplicate insertions MUST NEVER overwrite differing `reference_asset_sha256` records; ambiguous locators return all matches cleanly as `IDENTIFIER_AMBIGUOUS`.

## 3. Binary Bit Layout (`BCH_5`, 61 Bits Big-Endian)

```
Bits [0..4)    : protocol_version (4-bit uint; v1 = 0b0001)
Bits [4..13)   : namespace_id     (9-bit uint; 1..=511; 0 reserved)
Bits [13..61)  : locator_bits     (48-bit CSPRNG opaque identifier, formatted as 12 lower-hex chars)
```
