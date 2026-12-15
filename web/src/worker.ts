import type * as WasmModuleType from "./types_wasm.js";
import type * as OrtModuleType from "./types_ort.js";
import { probeBrowserCapabilities } from "./capabilities.js";
import { verifyPinnedModelBytes } from "./model_registry.js";
import type {
  RuntimeCapabilityRecord,
  WorkerBenchmarkGpuRequest,
  WorkerInboundMessage,
  WorkerOutboundMessage,
  WorkerVerifyRequest,
  WorkerVideoSegment,
  WorkerVideoSummary,
} from "./protocol.js";

interface WebCodecsSampleEntry {
  sample_index: number;
  byte_offset: number;
  byte_size: number;
  pts_us: number;
  duration_us: number;
  is_keyframe: boolean;
}

interface WebCodecsIndexJson {
  codec_string: string;
  avcc_description_hex: string;
  width: number;
  height: number;
  timescale: number;
  rotation_deg: number;
  total_samples: number;
  keyframe_indices: number[];
  samples: WebCodecsSampleEntry[];
}

interface VideoFrameLike {
  timestamp?: number;
  close(): void;
}

interface VideoDecoderLike {
  readonly decodeQueueSize: number;
  configure(cfg: Record<string, unknown>): void;
  decode(chunk: unknown): void;
  flush(): Promise<void>;
  close(): void;
}

interface VideoDecoderStaticLike {
  new (init: { output: (f: VideoFrameLike) => void; error: (e: unknown) => void }): VideoDecoderLike;
  isConfigSupported(cfg: Record<string, unknown>): Promise<{ supported?: boolean }>;
}

interface EncodedVideoChunkStaticLike {
  new (init: { type: "key" | "delta"; timestamp: number; duration?: number; data: Uint8Array }): unknown;
}

const WASM_VENDOR_URL = new URL("../vendor/cryptolens-wasm/cryptolens_wasm_probe.js", import.meta.url).toString();
const ORT_VENDOR_URL = new URL("../vendor/ort/ort.webgpu.min.mjs", import.meta.url).toString();

let wasmModPromise: Promise<{ mod: typeof WasmModuleType; initMs: number }> | null = null;
let ortModPromise: Promise<typeof OrtModuleType> | null = null;
const cancelledIds = new Set<string>();

function postOut(msg: WorkerOutboundMessage): void {
  self.postMessage(msg);
}

async function ensureWasmReady(): Promise<{ mod: typeof WasmModuleType; initMs: number }> {
  if (wasmModPromise) return wasmModPromise;
  wasmModPromise = (async () => {
    const t0 = performance.now();
    const mod = (await import(WASM_VENDOR_URL)) as typeof WasmModuleType;
    await mod.default();
    return { mod, initMs: performance.now() - t0 };
  })();
  return wasmModPromise;
}

async function ensureOrtReady(caps: RuntimeCapabilityRecord[]): Promise<typeof OrtModuleType> {
  if (!ortModPromise) {
    ortModPromise = import(ORT_VENDOR_URL) as Promise<typeof OrtModuleType>;
  }
  const ort = await ortModPromise;
  configureOrtEnvironment(ort, caps);
  return ort;
}

function configureOrtEnvironment(
  ort: typeof OrtModuleType,
  caps: RuntimeCapabilityRecord[]
): void {
  const isolated = typeof globalThis.crossOriginIsolated === "boolean" ? globalThis.crossOriginIsolated : false;
  const wasmCap = caps.find((c) => c.backend === "wasm_simd" || c.backend === "wasm_cpu");
  ort.env.wasm.wasmPaths = new URL("../vendor/ort/", import.meta.url).toString();
  ort.env.wasm.simd = wasmCap?.wasm_simd_supported ?? true;
  ort.env.wasm.numThreads = isolated ? Math.min(4, navigator.hardwareConcurrency || 2) : 1;
}

function parseJsonSafe(raw: string, stage: string): Record<string, unknown> {
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  if (parsed && parsed.error === true) {
    const code = typeof parsed.code === "string" ? parsed.code : `${stage}_FAILED`;
    const detail = typeof parsed.detail === "string" ? parsed.detail : raw;
    throw new Error(`${code}: ${detail}`);
  }
  return parsed;
}

function checkCancelled(requestId: string): void {
  if (cancelledIds.has(requestId)) {
    cancelledIds.delete(requestId);
    throw new Error("CANCELLED: job aborted in worker");
  }
}

function isMp4BytesOrExt(bytes: Uint8Array, ext: string): boolean {
  if (ext.toLowerCase() === "mp4") return true;
  if (bytes.length >= 8 && bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70) {
    return true;
  }
  return false;
}

function hexToUint8Array(hexStr: string): Uint8Array {
  const clean = hexStr.trim();
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16) & 0xff;
  }
  return out;
}

async function preprocessBitmapToTensor256(
  ort: typeof OrtModuleType,
  canvasSource: OffscreenCanvas
): Promise<OrtModuleType.Tensor> {
  const scaled = new OffscreenCanvas(256, 256);
  const ctx = scaled.getContext("2d");
  if (!ctx) throw new Error("OFFSCREEN_CANVAS_UNAVAILABLE");
  ctx.drawImage(canvasSource, 0, 0, 256, 256);
  const imgData = ctx.getImageData(0, 0, 256, 256).data;
  const chw = new Float32Array(3 * 256 * 256);
  const plane = 256 * 256;
  for (let i = 0; i < plane; i += 1) {
    const base = i * 4;
    chw[i] = ((imgData[base] ?? 0) / 127.5) - 1.0;
    chw[plane + i] = ((imgData[base + 1] ?? 0) / 127.5) - 1.0;
    chw[2 * plane + i] = ((imgData[base + 2] ?? 0) / 127.5) - 1.0;
  }
  return new ort.Tensor("float32", chw, [1, 3, 256, 256]);
}

async function decodeBoundedMp4WithWebCodecs(
  bytes: Uint8Array,
  demux: WebCodecsIndexJson,
  requestId: string,
  budgetFrames = 16
): Promise<{
  webCodecsSupported: boolean;
  webCodecsUsed: boolean;
  webCodecsFailureReason: string | null;
  sampledIndices: number[];
  decodedFramesCount: number;
  frameDiagnostics: WorkerVideoSummary["frameDiagnostics"];
  sampledIntervals: WorkerVideoSummary["sampledIntervals"];
  candidates: WorkerVideoSegment[];
  probeFrameCanvas: OffscreenCanvas | null;
}> {
  const total = demux.samples.length;
  const maxUs = demux.samples.reduce((m, s) => Math.max(m, s.pts_us + s.duration_us), 0);

  const g = globalThis as unknown as {
    VideoDecoder?: VideoDecoderStaticLike;
    EncodedVideoChunk?: EncodedVideoChunkStaticLike;
  };
  if (typeof g.VideoDecoder !== "function" || typeof g.EncodedVideoChunk !== "function") {
    const unsampled: WorkerVideoSegment[] = maxUs > 0
      ? [{
          segment_index: 0,
          start_us: 0,
          end_us: maxUs,
          kind: "UNKNOWN_UNSAMPLED",
          label: "WebCodecs unavailable in runtime; frames not decoded",
          severity: "unknown",
        }]
      : [];
    return {
      webCodecsSupported: false,
      webCodecsUsed: false,
      webCodecsFailureReason: "WebCodecs VideoDecoder API unavailable in current Worker environment",
      sampledIndices: [],
      decodedFramesCount: 0,
      frameDiagnostics: [],
      sampledIntervals: maxUs > 0 ? [{ start_us: 0, end_us: maxUs, sampled: false, frame_indices: [] }] : [],
      candidates: unsampled,
      probeFrameCanvas: null,
    };
  }

  const desc = hexToUint8Array(demux.avcc_description_hex);
  const decoderCfg: Record<string, unknown> = {
    codec: demux.codec_string,
    codedWidth: demux.width,
    codedHeight: demux.height,
    optimizeForLatency: true,
    hardwareAcceleration: "no-preference",
  };
  if (desc.byteLength >= 4) {
    decoderCfg.description = desc;
  }

  let supportRes: { supported?: boolean } = { supported: false };
  try {
    supportRes = await g.VideoDecoder.isConfigSupported(decoderCfg);
  } catch (err) {
    return {
      webCodecsSupported: false,
      webCodecsUsed: false,
      webCodecsFailureReason: `isConfigSupported rejected: ${err instanceof Error ? err.message : String(err)}`,
      sampledIndices: [],
      decodedFramesCount: 0,
      frameDiagnostics: [],
      sampledIntervals: maxUs > 0 ? [{ start_us: 0, end_us: maxUs, sampled: false, frame_indices: [] }] : [],
      candidates: maxUs > 0
        ? [{ segment_index: 0, start_us: 0, end_us: maxUs, kind: "UNKNOWN_UNSAMPLED", label: "Codec unsupported", severity: "unknown" }]
        : [],
      probeFrameCanvas: null,
    };
  }
  if (!supportRes.supported) {
    return {
      webCodecsSupported: false,
      webCodecsUsed: false,
      webCodecsFailureReason: `Codec ${demux.codec_string} unsupported by local WebCodecs decoder`,
      sampledIndices: [],
      decodedFramesCount: 0,
      frameDiagnostics: [],
      sampledIntervals: maxUs > 0 ? [{ start_us: 0, end_us: maxUs, sampled: false, frame_indices: [] }] : [],
      candidates: maxUs > 0
        ? [{ segment_index: 0, start_us: 0, end_us: maxUs, kind: "UNKNOWN_UNSAMPLED", label: "Codec unsupported", severity: "unknown" }]
        : [],
      probeFrameCanvas: null,
    };
  }

  // Pick bounded continuous prefix starting at keyframe 0 up to min(total, budgetFrames)
  // so P/B reference chains decode cleanly without dropping dependencies or exceeding memory.
  const cap = Math.max(1, Math.min(total, budgetFrames));
  const sampledIndices: number[] = [];
  for (let i = 0; i < cap; i += 1) sampledIndices.push(i);
  const sampleByPts = new Map<number, number>();
  for (const i of sampledIndices) {
    const s = demux.samples[i];
    if (s) sampleByPts.set(s.pts_us, i);
  }

  const lumaGrid = 32;
  const gridPixels = lumaGrid * lumaGrid;
  const scratchCanvas = new OffscreenCanvas(lumaGrid, lumaGrid);
  const scratchCtx = scratchCanvas.getContext("2d");
  let probeFrameCanvas: OffscreenCanvas | null = null;
  let prevLuma: Float32Array | null = null;
  let prevMeanLuma = 0;
  const frameDiagnostics: WorkerVideoSummary["frameDiagnostics"] = [];
  let decodeError: string | null = null;

  const decoder = new g.VideoDecoder({
    output(frame: VideoFrameLike) {
      try {
        if (!scratchCtx) return;
        const pts = typeof frame.timestamp === "number" ? frame.timestamp : 0;
        const sIdx = sampleByPts.get(pts) ?? frameDiagnostics.length;
        if (!probeFrameCanvas) {
          probeFrameCanvas = new OffscreenCanvas(256, 256);
          const pCtx = probeFrameCanvas.getContext("2d");
          pCtx?.drawImage(frame as unknown as CanvasImageSource, 0, 0, 256, 256);
        }
        scratchCtx.drawImage(frame as unknown as CanvasImageSource, 0, 0, lumaGrid, lumaGrid);
        const rgba = scratchCtx.getImageData(0, 0, lumaGrid, lumaGrid).data;
        const curLuma = new Float32Array(gridPixels);
        let sum = 0;
        for (let p = 0; p < gridPixels; p += 1) {
          const b = p * 4;
          const y = 0.299 * (rgba[b] ?? 0) + 0.587 * (rgba[b + 1] ?? 0) + 0.114 * (rgba[b + 2] ?? 0);
          const yn = y / 255.0;
          curLuma[p] = yn;
          sum += yn;
        }
        const meanLuma = sum / gridPixels;
        let residual = 0;
        if (prevLuma) {
          let sad = 0;
          for (let p = 0; p < gridPixels; p += 1) {
            sad += Math.abs((curLuma[p] ?? 0) - (prevLuma[p] ?? 0));
          }
          residual = sad / gridPixels;
        }
        const lumaDiff = prevLuma ? Math.abs(meanLuma - prevMeanLuma) : 0;
        prevLuma = curLuma;
        prevMeanLuma = meanLuma;
        frameDiagnostics.push({
          sample_index: sIdx,
          pts_us: pts,
          mean_luma: Number(meanLuma.toFixed(6)),
          luma_diff: Number(lumaDiff.toFixed(6)),
          temporal_residual: Number(residual.toFixed(6)),
        });
      } finally {
        frame.close();
      }
    },
    error(err: unknown) {
      decodeError = err instanceof Error ? err.message : String(err);
    },
  });

  try {
    decoder.configure(decoderCfg);
    for (const idx of sampledIndices) {
      checkCancelled(requestId);
      const s = demux.samples[idx];
      if (!s) continue;
      // Bounded backpressure guard: never flood decoder queue
      while (decoder.decodeQueueSize > 2) {
        await new Promise((r) => setTimeout(r, 2));
        checkCancelled(requestId);
      }
      const chunkBytes = bytes.subarray(s.byte_offset, s.byte_offset + s.byte_size);
      const chunk = new g.EncodedVideoChunk({
        type: s.is_keyframe ? "key" : "delta",
        timestamp: s.pts_us,
        duration: s.duration_us,
        data: chunkBytes,
      });
      decoder.decode(chunk);
    }
    await decoder.flush();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.startsWith("CANCELLED:")) throw err;
    decodeError = decodeError ?? msg;
  } finally {
    try {
      decoder.close();
    } catch {
      // already closed
    }
  }

  const lastSampledEnd = cap > 0 && demux.samples[cap - 1]
    ? (demux.samples[cap - 1]!.pts_us + demux.samples[cap - 1]!.duration_us)
    : 0;
  const peakRes = frameDiagnostics.reduce((m, f) => Math.max(m, f.temporal_residual), 0);
  const sampledIntervals: WorkerVideoSummary["sampledIntervals"] = [];
  if (lastSampledEnd > 0) {
    sampledIntervals.push({
      start_us: 0,
      end_us: lastSampledEnd,
      sampled: frameDiagnostics.length > 0,
      frame_indices: sampledIndices,
      peak_residual: Number(peakRes.toFixed(6)),
    });
  }
  if (maxUs > lastSampledEnd) {
    sampledIntervals.push({
      start_us: lastSampledEnd,
      end_us: maxUs,
      sampled: false,
      frame_indices: [],
    });
  }

  const candidates: WorkerVideoSegment[] = [];
  let segCounter = 0;
  for (let i = 1; i < frameDiagnostics.length; i += 1) {
    const fd = frameDiagnostics[i]!;
    if (fd.temporal_residual >= 0.14) {
      const s = demux.samples[fd.sample_index];
      candidates.push({
        segment_index: segCounter++,
        start_us: fd.pts_us,
        end_us: fd.pts_us + (s?.duration_us ?? 33_333),
        kind: "CANDIDATE",
        label: `Temporal residual spike (${fd.temporal_residual.toFixed(3)}) — non-cryptographic heuristic cue`,
        severity: "medium",
      });
    }
  }
  if (maxUs > lastSampledEnd) {
    candidates.push({
      segment_index: segCounter++,
      start_us: lastSampledEnd,
      end_us: maxUs,
      kind: "UNKNOWN_UNSAMPLED",
      label: `Unsampled tail (${((maxUs - lastSampledEnd) / 1e6).toFixed(2)}s beyond bounded decode budget ${cap}/${total})`,
      severity: "unknown",
    });
  } else if (candidates.length === 0 && lastSampledEnd > 0) {
    candidates.push({
      segment_index: 0,
      start_us: 0,
      end_us: lastSampledEnd,
      kind: "INTACT_SAMPLED",
      label: `Sampled window ${frameDiagnostics.length}/${total} decoded without strong residual spikes`,
      severity: "info",
    });
  }

  return {
    webCodecsSupported: true,
    webCodecsUsed: frameDiagnostics.length > 0,
    webCodecsFailureReason: decodeError,
    sampledIndices,
    decodedFramesCount: frameDiagnostics.length,
    frameDiagnostics,
    sampledIntervals,
    candidates,
    probeFrameCanvas,
  };
}

async function handleVideoVerify(
  req: WorkerVerifyRequest,
  wasm: typeof WasmModuleType,
  bytes: Uint8Array,
  initialCaps: RuntimeCapabilityRecord[],
  stageTimingsMs: Record<string, number>
): Promise<void> {
  let capabilities = initialCaps;
  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "bmff_inspection",
    percent: 25,
    detail: "Inspecting bounded ISO-BMFF container boxes and contract limits",
  });
  const tIng = performance.now();
  const bmffMeta = parseJsonSafe(wasm.inspect_video_bmff_in_wasm(bytes), "VIDEO_BMFF");
  stageTimingsMs.ingestion = performance.now() - tIng;
  checkCancelled(req.requestId);

  const widthPx = Number(bmffMeta.width ?? 0);
  const heightPx = Number(bmffMeta.height ?? 0);
  const schedulerPlan = parseJsonSafe(
    wasm.schedule_plan_in_wasm(
      JSON.stringify({
        profile: req.profile,
        limits: null,
        input: {
          file_bytes: bytes.byteLength,
          width_px: widthPx,
          height_px: heightPx,
          active_queue_depth: 0,
          has_spatial_reference: false,
          allow_research_models: req.profile === "deep_research",
          cancelled: false,
        },
        capabilities,
      })
    ),
    "SCHEDULER"
  );
  checkCancelled(req.requestId);

  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "c2pa_bmff",
    percent: 50,
    detail: "Verifying offline MP4 C2PA manifest & BMFF hard bindings",
  });
  const tC2pa = performance.now();
  const c2paOut = parseJsonSafe(
    wasm.verify_video_c2pa_in_wasm(
      bytes,
      req.extensionHint,
      req.anchorPem,
      "",
      req.researchProfile,
      req.validationEpoch,
      new Uint8Array(0)
    ),
    "VIDEO_C2PA"
  );
  stageTimingsMs.c2pa = performance.now() - tC2pa;
  checkCancelled(req.requestId);

  const c2paInner = (c2paOut.c2pa ?? {}) as Record<string, unknown>;
  const allObservations: unknown[] = Array.isArray(c2paInner.observations)
    ? [...c2paInner.observations]
    : [];

  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "webcodecs_decode",
    percent: 70,
    detail: "Extracting bounded BMFF sample table and probing WebCodecs VideoDecoder",
  });
  let demux: WebCodecsIndexJson | null = null;
  let demuxErr: string | null = null;
  try {
    demux = parseJsonSafe(
      wasm.extract_mp4_webcodecs_index_in_wasm(bytes),
      "VIDEO_DEMUX"
    ) as unknown as WebCodecsIndexJson;
  } catch (err) {
    demuxErr = err instanceof Error ? err.message : String(err);
  }

  let webCodecsSupported = false;
  let webCodecsUsed = false;
  let webCodecsFailureReason: string | null = demuxErr;
  let sampledIndices: number[] = [];
  let decodedFramesCount = 0;
  let frameDiagnostics: WorkerVideoSummary["frameDiagnostics"] = [];
  let sampledIntervals: WorkerVideoSummary["sampledIntervals"] = [];
  let candidates: WorkerVideoSegment[] = [];
  let probeCanvas: OffscreenCanvas | null = null;

  if (demux) {
    const budget = req.profile === "fast" ? 8 : req.profile === "balanced" ? 16 : 24;
    const tDec = performance.now();
    const decRes = await decodeBoundedMp4WithWebCodecs(bytes, demux, req.requestId, budget);
    stageTimingsMs.video_decode = performance.now() - tDec;
    webCodecsSupported = decRes.webCodecsSupported;
    webCodecsUsed = decRes.webCodecsUsed;
    webCodecsFailureReason = decRes.webCodecsFailureReason;
    sampledIndices = decRes.sampledIndices;
    decodedFramesCount = decRes.decodedFramesCount;
    frameDiagnostics = decRes.frameDiagnostics;
    sampledIntervals = decRes.sampledIntervals;
    candidates = decRes.candidates;
    probeCanvas = decRes.probeFrameCanvas;
  }

  let watermarkResult: Record<string, unknown> | null = null;
  if (req.profile !== "fast" && req.modelBytes && req.expectedModelSha256 && probeCanvas) {
    postOut({
      type: "progress",
      requestId: req.requestId,
      stage: "onnx_video_frame",
      percent: 85,
      detail: "Probing TrustMark Q ONNX decoder on sampled video keyframe",
    });
    const hashCheck = await verifyPinnedModelBytes(req.modelBytes, req.expectedModelSha256);
    if (!hashCheck.ok) {
      throw new Error(`MODEL_HASH_MISMATCH: expected=${req.expectedModelSha256} actual=${hashCheck.actualSha256}`);
    }
    const ort = await ensureOrtReady(capabilities);
    const session = await ort.InferenceSession.create(new Uint8Array(req.modelBytes), {
      executionProviders: ["wasm"],
      graphOptimizationLevel: "all",
    });
    const tensor = await preprocessBitmapToTensor256(ort, probeCanvas);
    try {
      const inputName = session.inputNames[0] ?? "image";
      const outMap = await session.run({ [inputName]: tensor });
      const outName = session.outputNames[0] ?? Object.keys(outMap)[0] ?? "output";
      const outTensor = outMap[outName];
      const logits = outTensor ? await outTensor.getData() : new Float32Array();
      let absSum = 0;
      const n = Math.min(100, logits.length);
      for (let i = 0; i < n; i += 1) absSum += Math.abs(Number(logits[i] ?? 0));
      watermarkResult = {
        probed_frame_index: sampledIndices[0] ?? 0,
        model_sha256: hashCheck.actualSha256,
        actual_ep: "wasm",
        mean_abs_logit_preview: n > 0 ? Number((absSum / n).toFixed(6)) : 0,
      };
      for (const t of Object.values(outMap) as OrtModuleType.Tensor[]) t.dispose();
    } finally {
      tensor.dispose();
      await session.release();
    }
  }

  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "reconcile",
    percent: 95,
    detail: "Executing paraconsistent v2 evidence reconciliation in WASM",
  });
  const tRec = performance.now();
  const reconciliation = parseJsonSafe(
    wasm.reconcile_v2_in_wasm(JSON.stringify(allObservations), ""),
    "RECONCILE"
  );
  stageTimingsMs.reconcile = performance.now() - tRec;

  const videoSummary: WorkerVideoSummary = {
    metadata: bmffMeta,
    demuxIndexSummary: demux
      ? {
          codec_string: demux.codec_string,
          total_samples: demux.total_samples,
          sampled_indices: sampledIndices,
        }
      : null,
    webCodecsSupported,
    webCodecsUsed,
    webCodecsFailureReason,
    decodedFramesCount,
    sampledIntervals,
    frameDiagnostics,
    candidates,
    telemetryNote:
      "WebCodecs VideoDecoder capability or decode success NEVER establishes hardware GPU acceleration verification or footage authenticity.",
  };

  const isolated = typeof globalThis.crossOriginIsolated === "boolean" ? globalThis.crossOriginIsolated : false;
  const mem = (performance as unknown as { memory?: { usedJSHeapSize?: number } }).memory;
  postOut({
    type: "verify_result",
    requestId: req.requestId,
    ingestion: bmffMeta,
    c2pa: c2paOut,
    spatial: null,
    reconciliation,
    schedulerPlan,
    watermarkResult,
    videoSummary,
    capabilities,
    stageTimingsMs,
    telemetry: {
      crossOriginIsolated: isolated,
      threadingMode: isolated ? "shared_memory_multi_thread" : "single_threaded_fallback",
      jsHeapUsedBytes: typeof mem?.usedJSHeapSize === "number" ? mem.usedJSHeapSize : null,
      gpuMemoryMeasured: false,
      gpuMemoryNote: "WebGPU API does not expose authoritative process VRAM telemetry in standard browser sandbox",
    },
  });
}

async function preprocessImageToTensor256(
  ort: typeof OrtModuleType,
  bytes: Uint8Array,
  mimeExt: string
): Promise<{
  tensor: OrtModuleType.Tensor;
  decodePreprocessMs: number;
  width: number;
  height: number;
}> {
  const t0 = performance.now();
  const mime = mimeExt === "png" ? "image/png" : "image/jpeg";
  const blob = new Blob([new Uint8Array(bytes)], { type: mime });
  const bmp = await createImageBitmap(blob);
  const w = bmp.width;
  const h = bmp.height;
  const canvas = new OffscreenCanvas(256, 256);
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    bmp.close();
    throw new Error("OFFSCREEN_CANVAS_UNAVAILABLE");
  }
  ctx.drawImage(bmp, 0, 0, 256, 256);
  bmp.close();
  const imgData = ctx.getImageData(0, 0, 256, 256).data;
  const chw = new Float32Array(3 * 256 * 256);
  const plane = 256 * 256;
  for (let i = 0; i < plane; i += 1) {
    const base = i * 4;
    chw[i] = ((imgData[base] ?? 0) / 127.5) - 1.0;
    chw[plane + i] = ((imgData[base + 1] ?? 0) / 127.5) - 1.0;
    chw[2 * plane + i] = ((imgData[base + 2] ?? 0) / 127.5) - 1.0;
  }
  const tensor = new ort.Tensor("float32", chw, [1, 3, 256, 256]);
  return { tensor, decodePreprocessMs: performance.now() - t0, width: w, height: h };
}

async function runOrtModelInference(
  modelBuffer: ArrayBuffer,
  expectedSha256: string,
  inputBytes: Uint8Array,
  ext: string,
  allowWebGpu: boolean,
  caps: RuntimeCapabilityRecord[],
  forceSimulateDeviceLoss: boolean
): Promise<{
  watermarkResult: Record<string, unknown>;
  updatedCaps: RuntimeCapabilityRecord[];
  timings: { modelLoadMs: number; tensorPrepMs: number; inferenceMs: number; outputProcessMs: number };
}> {
  const hashCheck = await verifyPinnedModelBytes(modelBuffer, expectedSha256);
  if (!hashCheck.ok) {
    throw new Error(
      `MODEL_HASH_MISMATCH: expected=${expectedSha256} actual=${hashCheck.actualSha256}`
    );
  }
  const ort = await ensureOrtReady(caps);

  const webgpuCap = caps.find((c) => c.backend === "webgpu");
  const canTryWebGpu =
    allowWebGpu &&
    webgpuCap !== undefined &&
    webgpuCap.outcome === "supported" &&
    !webgpuCap.is_software_renderer;

  const requestedEp = canTryWebGpu ? "webgpu" : "wasm";
  let actualEp: "webgpu" | "wasm" = requestedEp;
  let fallbackReason: string | null = null;
  let session: OrtModuleType.InferenceSession | null = null;
  let modelLoadMs = 0;

  if (forceSimulateDeviceLoss && canTryWebGpu) {
    fallbackReason = "Simulated WebGPU GPUDevice.lost recovery triggered";
    actualEp = "wasm";
  } else if (canTryWebGpu) {
    const tLoad = performance.now();
    try {
      session = await ort.InferenceSession.create(new Uint8Array(modelBuffer), {
        executionProviders: ["webgpu"],
        graphOptimizationLevel: "all",
      });
      modelLoadMs = performance.now() - tLoad;
    } catch (err) {
      fallbackReason = `WebGPU session creation failed: ${err instanceof Error ? err.message : String(err)}`;
      actualEp = "wasm";
    }
  }

  if (!session) {
    const tLoad = performance.now();
    session = await ort.InferenceSession.create(new Uint8Array(modelBuffer), {
      executionProviders: ["wasm"],
      graphOptimizationLevel: "all",
    });
    modelLoadMs = performance.now() - tLoad;
  }

  const prep = await preprocessImageToTensor256(ort, inputBytes, ext);
  const inputName = session.inputNames[0] ?? "image";
  let outMap: Record<string, OrtModuleType.Tensor> | null = null;
  const tInf = performance.now();
  try {
    outMap = await session.run({ [inputName]: prep.tensor });
  } catch (err) {
    if (actualEp === "webgpu") {
      fallbackReason = `WebGPU runtime failure; falling back to WASM: ${err instanceof Error ? err.message : String(err)}`;
      await session.release();
      actualEp = "wasm";
      session = await ort.InferenceSession.create(new Uint8Array(modelBuffer), {
        executionProviders: ["wasm"],
        graphOptimizationLevel: "all",
      });
      outMap = await session.run({ [inputName]: prep.tensor });
    } else {
      throw err;
    }
  }
  const inferenceMs = performance.now() - tInf;

  const tPost = performance.now();
  if (!outMap) {
    throw new Error("EMPTY_OUTPUT_MAP");
  }
  const outName = session.outputNames[0] ?? Object.keys(outMap)[0] ?? "output";
  const outTensor = outMap[outName];
  if (!outTensor) {
    throw new Error("EMPTY_MODEL_OUTPUT");
  }
  const logits = await outTensor.getData();
  const sampleCount = Math.min(100, logits.length);
  let marginSum = 0;
  for (let i = 0; i < sampleCount; i += 1) {
    marginSum += Math.abs(Number(logits[i] ?? 0));
  }
  const meanAbsLogit = sampleCount > 0 ? marginSum / sampleCount : 0;
  const outputProcessMs = performance.now() - tPost;

  prep.tensor.dispose();
  for (const t of Object.values(outMap) as OrtModuleType.Tensor[]) {
    t.dispose();
  }
  await session.release();

  const updatedCaps = caps.map((c) => {
    if (c.backend !== "webgpu") return c;
    if (!canTryWebGpu && !forceSimulateDeviceLoss) return c;
    if (actualEp === "webgpu" && !c.is_software_renderer) {
      return {
        ...c,
        actual_provider: "webgpu",
        outcome: "successful_execution" as const,
        hardware_accelerated_verified: true,
        failure_reason: null,
      };
    }
    return {
      ...c,
      actual_provider: "wasm",
      outcome: "runtime_failure" as const,
      hardware_accelerated_verified: false,
      failure_reason: fallbackReason ?? c.failure_reason,
      fallback_from: "webgpu" as const,
    };
  });

  return {
    watermarkResult: {
      model_sha256: hashCheck.actualSha256,
      requested_ep: requestedEp,
      actual_ep: actualEp,
      fallback_reason: fallbackReason,
      output_dims: [...outTensor.dims],
      mean_abs_logit_preview: Number(meanAbsLogit.toFixed(6)),
    },
    updatedCaps,
    timings: {
      modelLoadMs,
      tensorPrepMs: prep.decodePreprocessMs,
      inferenceMs,
      outputProcessMs,
    },
  };
}

const MAX_WORKER_MEDIA_BYTES = 64 * 1024 * 1024;
const MAX_WORKER_ANCHOR_CHARS = 512 * 1024;
const MAX_WORKER_SPATIAL_CHARS = 8 * 1024 * 1024;
const MAX_WORKER_MODEL_BYTES = 128 * 1024 * 1024;

async function handleVerify(req: WorkerVerifyRequest): Promise<void> {
  if (!(req.assetBytes instanceof ArrayBuffer) || req.assetBytes.byteLength === 0 || req.assetBytes.byteLength > MAX_WORKER_MEDIA_BYTES) {
    throw new Error("FAILED_WORKER_MEDIA_BOUNDS: assetBytes missing or outside 1..=64 MiB");
  }
  if (typeof req.anchorPem !== "string" || req.anchorPem.length > MAX_WORKER_ANCHOR_CHARS) {
    throw new Error("FAILED_WORKER_ANCHOR_BOUNDS: anchorPem exceeds 512 KiB");
  }
  if (req.spatialProofJson !== null && (typeof req.spatialProofJson !== "string" || req.spatialProofJson.length > MAX_WORKER_SPATIAL_CHARS)) {
    throw new Error("FAILED_WORKER_SPATIAL_BOUNDS: spatialProofJson exceeds 8 MiB");
  }
  if (req.modelBytes !== null && (!(req.modelBytes instanceof ArrayBuffer) || req.modelBytes.byteLength === 0 || req.modelBytes.byteLength > MAX_WORKER_MODEL_BYTES)) {
    throw new Error("FAILED_WORKER_MODEL_BOUNDS: modelBytes outside 1..=128 MiB");
  }
  const stageTimingsMs: Record<string, number> = {};
  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "init_wasm",
    percent: 10,
    detail: "Initializing local Rust/WASM verification core",
  });
  const wasmCtx = await ensureWasmReady();
  const wasm = wasmCtx.mod;
  stageTimingsMs.wasm_init = wasmCtx.initMs;
  checkCancelled(req.requestId);

  const probeT0 = performance.now();
  let capabilities = await probeBrowserCapabilities();
  stageTimingsMs.capability_probe = performance.now() - probeT0;
  checkCancelled(req.requestId);

  const bytes = new Uint8Array(req.assetBytes);
  if (isMp4BytesOrExt(bytes, req.extensionHint)) {
    await handleVideoVerify(req, wasm, bytes, capabilities, stageTimingsMs);
    return;
  }
  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "media_ingestion",
    percent: 25,
    detail: "Validating media container bounds and hashing bytes",
  });
  const tIng = performance.now();
  const ingestion = parseJsonSafe(
    wasm.inspect_media_in_wasm(bytes, req.extensionHint, ""),
    "INGESTION"
  );
  stageTimingsMs.ingestion = performance.now() - tIng;
  checkCancelled(req.requestId);

  const widthPx = Number(ingestion.width ?? 0);
  const heightPx = Number(ingestion.height ?? 0);

  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "scheduler",
    percent: 40,
    detail: `Scheduling bounded execution profile '${req.profile}'`,
  });
  const schedulerReq = {
    profile: req.profile,
    limits: null,
    input: {
      file_bytes: bytes.byteLength,
      width_px: widthPx,
      height_px: heightPx,
      active_queue_depth: 0,
      has_spatial_reference: Boolean(req.spatialProofJson),
      allow_research_models: req.profile === "deep_research",
      cancelled: false,
    },
    capabilities,
  };
  const schedulerPlan = parseJsonSafe(
    wasm.schedule_plan_in_wasm(JSON.stringify(schedulerReq)),
    "SCHEDULER"
  );
  checkCancelled(req.requestId);

  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "c2pa",
    percent: 60,
    detail: "Running offline C2PA signature, binding & PKI verification",
  });
  const tC2pa = performance.now();
  const c2pa = parseJsonSafe(
    wasm.verify_c2pa_with_options_in_wasm(
      bytes,
      req.extensionHint,
      req.anchorPem,
      "",
      req.researchProfile,
      req.validationEpoch,
      new Uint8Array(0)
    ),
    "C2PA"
  );
  stageTimingsMs.c2pa = performance.now() - tC2pa;
  checkCancelled(req.requestId);

  let spatial: Record<string, unknown> | null = null;
  const allObservations: unknown[] = Array.isArray(c2pa.observations) ? [...c2pa.observations] : [];
  if (req.spatialProofJson) {
    postOut({
      type: "progress",
      requestId: req.requestId,
      stage: "spatial",
      percent: 75,
      detail: "Verifying authenticated spatial Merkle commitment",
    });
    const tSp = performance.now();
    if (req.referenceC2paBytes) {
      spatial = parseJsonSafe(
        wasm.verify_c2pa_spatial_in_wasm(
          new Uint8Array(req.referenceC2paBytes),
          bytes,
          req.extensionHint,
          req.anchorPem,
          req.spatialProofJson
        ),
        "SPATIAL_C2PA"
      );
      if (Array.isArray(spatial.observations)) {
        allObservations.push(...spatial.observations);
      }
    } else {
      spatial = parseJsonSafe(
        wasm.verify_spatial_in_wasm(bytes, req.extensionHint, req.spatialProofJson),
        "SPATIAL"
      );
    }
    stageTimingsMs.spatial = performance.now() - tSp;
    checkCancelled(req.requestId);
  }

  let watermarkResult: Record<string, unknown> | null = null;
  if (req.profile !== "fast" && req.modelBytes && req.expectedModelSha256) {
    postOut({
      type: "progress",
      requestId: req.requestId,
      stage: "onnx_inference",
      percent: 85,
      detail: "Verifying local ONNX SHA-256 and running bounded worker inference",
    });
    const ortOut = await runOrtModelInference(
      req.modelBytes,
      req.expectedModelSha256,
      bytes,
      req.extensionHint,
      req.allowWebGpu,
      capabilities,
      Boolean(req.forceSimulateDeviceLoss)
    );
    watermarkResult = ortOut.watermarkResult;
    capabilities = ortOut.updatedCaps;
    stageTimingsMs.model_load = ortOut.timings.modelLoadMs;
    stageTimingsMs.preprocess = ortOut.timings.tensorPrepMs;
    stageTimingsMs.inference = ortOut.timings.inferenceMs;
    stageTimingsMs.postprocess = ortOut.timings.outputProcessMs;
    checkCancelled(req.requestId);
  }

  postOut({
    type: "progress",
    requestId: req.requestId,
    stage: "reconcile",
    percent: 95,
    detail: "Executing paraconsistent v2 evidence reconciliation in WASM",
  });
  const tRec = performance.now();
  const reconciliation = parseJsonSafe(
    wasm.reconcile_v2_in_wasm(JSON.stringify(allObservations), ""),
    "RECONCILE"
  );
  stageTimingsMs.reconcile = performance.now() - tRec;

  const isolated = typeof globalThis.crossOriginIsolated === "boolean" ? globalThis.crossOriginIsolated : false;
  const mem = (performance as unknown as { memory?: { usedJSHeapSize?: number } }).memory;
  postOut({
    type: "verify_result",
    requestId: req.requestId,
    ingestion,
    c2pa,
    spatial,
    reconciliation,
    schedulerPlan,
    watermarkResult,
    videoSummary: null,
    capabilities,
    stageTimingsMs,
    telemetry: {
      crossOriginIsolated: isolated,
      threadingMode: isolated ? "shared_memory_multi_thread" : "single_threaded_fallback",
      jsHeapUsedBytes: typeof mem?.usedJSHeapSize === "number" ? mem.usedJSHeapSize : null,
      gpuMemoryMeasured: false,
      gpuMemoryNote: "WebGPU API does not expose authoritative process VRAM telemetry in standard browser sandbox",
    },
  });
}

async function handleGpuBenchmark(req: WorkerBenchmarkGpuRequest): Promise<void> {
  const caps = await probeBrowserCapabilities();
  const ort = await ensureOrtReady(caps);

  let modelU8: Uint8Array;
  let verifiedHash: string | null = null;
  if (req.modelBytes && req.expectedModelSha256) {
    const chk = await verifyPinnedModelBytes(req.modelBytes, req.expectedModelSha256);
    if (!chk.ok) {
      throw new Error(`MODEL_HASH_MISMATCH: expected=${req.expectedModelSha256} actual=${chk.actualSha256}`);
    }
    verifiedHash = chk.actualSha256;
    modelU8 = new Uint8Array(req.modelBytes);
  } else {
    throw new Error("BENCHMARK_REQUIRES_LOCAL_MODEL_BYTES");
  }

  const webgpuCap = caps.find((c) => c.backend === "webgpu");
  const canTryWebGpu =
    webgpuCap !== undefined && webgpuCap.outcome === "supported" && !webgpuCap.is_software_renderer;

  const results: Record<string, unknown> = {
    capabilitiesBefore: caps,
    verifiedModelSha256: verifiedHash,
    canTryWebGpu,
    providers: {} as Record<string, unknown>,
  };

  const epList: ("wasm" | "webgpu")[] = canTryWebGpu ? ["wasm", "webgpu"] : ["wasm"];
  const providersMap = results.providers as Record<string, unknown>;

  for (const ep of epList) {
    const tLoad0 = performance.now();
    try {
      const session = await ort.InferenceSession.create(modelU8, {
        executionProviders: [ep],
        graphOptimizationLevel: "all",
      });
      const loadMs = performance.now() - tLoad0;
      const inputName = session.inputNames[0] ?? "image";
      const inputBuf = new Float32Array(1 * 3 * 256 * 256);
      for (let i = 0; i < inputBuf.length; i += 1) {
        inputBuf[i] = ((i % 251) / 125.5) - 1.0;
      }

      const coldT0 = performance.now();
      const firstTensor = new ort.Tensor("float32", inputBuf, [1, 3, 256, 256]);
      const coldOut = await session.run({ [inputName]: firstTensor });
      const outKey = session.outputNames[0] ?? Object.keys(coldOut)[0] ?? "output";
      const coldTensor = coldOut[outKey];
      const coldData = coldTensor ? await coldTensor.getData() : new Float32Array();
      const coldMs = performance.now() - coldT0;
      if (!req.tensorReuse) {
        firstTensor.dispose();
      }
      for (const t of Object.values(coldOut) as OrtModuleType.Tensor[]) t.dispose();

      const warmLatencies: number[] = [];
      let lastPreview = Array.from(coldData.slice(0, 8)).map((x) => Number(x));
      let reusableTensor = req.tensorReuse ? firstTensor : null;

      for (let k = 0; k < req.iterations; k += 1) {
        const tRun0 = performance.now();
        const feedTensor = reusableTensor ?? new ort.Tensor("float32", inputBuf, [1, 3, 256, 256]);
        const out = await session.run({ [inputName]: feedTensor });
        const outT = out[outKey];
        const arr = outT ? await outT.getData() : new Float32Array();
        warmLatencies.push(performance.now() - tRun0);
        if (k === req.iterations - 1) {
          lastPreview = Array.from(arr.slice(0, 8)).map((x) => Number(x));
        }
        if (!req.tensorReuse) feedTensor.dispose();
        for (const t of Object.values(out) as OrtModuleType.Tensor[]) t.dispose();
      }
      if (reusableTensor) {
        reusableTensor.dispose();
        reusableTensor = null;
      }
      await session.release();

      providersMap[ep] = {
        status: "successful_execution",
        loadMs,
        coldMs,
        warmLatenciesMs: warmLatencies,
        outputPreview: lastPreview,
        tensorReuse: req.tensorReuse,
      };
    } catch (err) {
      providersMap[ep] = {
        status: "failed",
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  postOut({
    type: "gpu_bench_result",
    requestId: req.requestId,
    result: results,
  });
}

self.onmessage = async (event: MessageEvent<WorkerInboundMessage>) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object" || typeof msg.requestId !== "string") return;

  if (msg.type === "cancel") {
    cancelledIds.add(msg.requestId);
    return;
  }

  try {
    if (msg.type === "probe_capabilities") {
      const wasmCtx = await ensureWasmReady();
      const g0 = performance.now();
      const capabilities = await probeBrowserCapabilities();
      postOut({
        type: "capabilities",
        requestId: msg.requestId,
        capabilities,
        timingsMs: { wasmCompileInitMs: wasmCtx.initMs, gpuProbeMs: performance.now() - g0 },
      });
      return;
    }

    if (msg.type === "verify_media") {
      await handleVerify(msg);
      return;
    }

    if (msg.type === "benchmark_webgpu") {
      await handleGpuBenchmark(msg);
      return;
    }
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    const isCancel = detail.startsWith("CANCELLED:");
    postOut({
      type: "error",
      requestId: msg.requestId,
      code: isCancel ? "CANCELLED" : "WORKER_EXECUTION_ERROR",
      detail,
      cancelled: isCancel,
    });
  }
};
