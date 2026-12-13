# Architecture Decisions & Cross-Layer Traceability (`M09-T03`–`T21`)

**Primary Record:** [`docs/architecture/ADR-005-chronos-video-temporal-engine.md`](../../docs/architecture/ADR-005-chronos-video-temporal-engine.md)  

## Cross-Layer Boundary Matrix
| Layer | Crate / Module | Responsibility & Boundary |
|---|---|---|
| BMFF Parser & Demux | `crates/cryptolens-video/src/{contract,bmff}.rs` | `#![forbid(unsafe_code)]`; bounds (`depth`, `boxes`, `stsz`, pixels, duration); `Mp4WebCodecsIndex` (`avcC` + sample ranges) |
| Temporal Merkle Proof | `crates/cryptolens-video/src/temporal_commit.rs` | RFC 9162 domain-separated uncompressed frame commitment (`survives_lossy_recompression=false`) |
| Video C2PA Verifier & Signer | `crates/cryptolens-provenance/src/video_c2pa.rs`, `cryptolens-fixtures` | `c2pa.hash.bmff*` validation, COSE + TrustPolicy check, test-only ephemeral MP4 signing CLI |
| Browser WASM Endpoints | `experiments/wasm-c2pa-probe/src/lib.rs` | `inspect_video_bmff_in_wasm`, `extract_mp4_webcodecs_index_in_wasm`, `verify_video_c2pa_in_wasm`, `verify_temporal_commitment_in_wasm` |
| Python Streaming Decoder & Sampler | `src/cryptolens_ref/video/{decoder,sampling}.py` | No-GPL subprocess isolation, URI blocking, cancellation, explicit `UNKNOWN_UNSAMPLED` gaps |
| Forensics, Watermark & Fusion | `src/cryptolens_ref/video/{temporal_forensics,spatiotemporal,fusion_video}.py` | `JSD`, flow MAD, `ELA+Haar`, `TrustMark Q` probe, non-averaging `VCF-01..VCF-05` reconciliation |
| WebCodecs UI Lab | `web/src/{worker,main,protocol,types_wasm}.*` | Worker `VideoDecoder` backpressure (`decodeQueueSize<=2`), `frame.close()`, clickable timeline chip seek |
