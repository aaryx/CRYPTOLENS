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
} from "./protocol.js";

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

async function handleVerify(req: WorkerVerifyRequest): Promise<void> {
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
