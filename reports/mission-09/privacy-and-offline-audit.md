# Privacy, Offline-Strict & Zero-Network Verification Report (`M09-T28`)

**Date:** 2026-12-13  

## 1. Verified Native & Browser Isolation Controls
1. **Python Reference Pipeline (`tests/test_m09_decoder_sampling_forensics.py`):**
   - Monkeypatched `socket.create_connection` and `urllib.request.urlopen` to fail unconditionally if called. Executed full end-to-end `analyze_video_local` cleanly offline across clean panning, `VCF-02` broken-BMFF, `VCF-01` signed-splice, and TrustMark probing without triggering network I/O.
2. **Decoder Path Hardening (`src/cryptolens_ref/video/decoder.py`):**
   - Enforces `FORBIDDEN_URI_PREFIXES` (`http://`, `https://`, `rtmp://`, `rtsp://`, `udp://`, `tcp://`, `concat:`, `subfile:`, `pipe:`) before opening any file handle and enforces `-protocol_whitelist file,pipe` on system `ffprobe`.
3. **Browser Sandbox (`web/`):**
   - Strict CSP (`default-src 'self'; media-src 'self' blob:; connect-src 'self'; object-src 'none'`).
   - Verified `externalRequestsCount: 0` during live HeadlessChrome 158 verification of `.mp4` assets via Playwright request interceptor.
4. **Revocation Privacy Honesty (`c2pa_adapter` & `trust_policy`):**
   - Offline strict verification refuses silent AIA/OCSP/CRL HTTP phone-home queries (`RevocationStatus::SkippedOffline`) and surfaces the offline gap directly inside evidence records.
