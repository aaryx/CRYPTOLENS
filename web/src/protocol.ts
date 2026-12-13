export type ExecutionBackend =
  | "native_cpu"
  | "wasm_cpu"
  | "wasm_simd"
  | "webgpu"
  | "native_gpu_directml"
  | "native_gpu_cuda";

export type CapabilityOutcome =
  | "supported"
  | "unsupported"
  | "explicitly_disabled"
  | "initialization_failure"
  | "runtime_failure"
  | "successful_execution";

export interface RuntimeCapabilityRecord {
  schema_version: "cryptolens.runtime_capability.v1";
  backend: ExecutionBackend;
  requested_provider: string;
  actual_provider: string;
  outcome: CapabilityOutcome;
  browser_user_agent: string | null;
  adapter_vendor: string | null;
  adapter_architecture: string | null;
  adapter_description: string | null;
  is_software_renderer: boolean;
  hardware_accelerated_verified: boolean;
  wasm_simd_supported: boolean;
  cross_origin_isolated: boolean;
  threading_supported: boolean;
  max_buffer_size_bytes: number | null;
  max_storage_buffer_binding_size_bytes: number | null;
  failure_reason: string | null;
  fallback_from: ExecutionBackend | null;
}

export type ExecutionProfile = "fast" | "balanced" | "deep_research";

export interface WorkerVerifyRequest {
  type: "verify_media";
  requestId: string;
  profile: ExecutionProfile;
  assetBytes: ArrayBuffer;
  fileName: string;
  extensionHint: string;
  anchorPem: string;
  spatialProofJson: string | null;
  referenceC2paBytes: ArrayBuffer | null;
  researchProfile: boolean;
  validationEpoch: number;
  allowWebGpu: boolean;
  modelBytes: ArrayBuffer | null;
  expectedModelSha256: string | null;
  forceSimulateDeviceLoss?: boolean;
}

export interface WorkerBenchmarkGpuRequest {
  type: "benchmark_webgpu";
  requestId: string;
  iterations: number;
  tensorReuse: boolean;
  modelBytes: ArrayBuffer | null;
  expectedModelSha256: string | null;
}

export interface WorkerProbeRequest {
  type: "probe_capabilities";
  requestId: string;
}

export interface WorkerCancelRequest {
  type: "cancel";
  requestId: string;
}

export type WorkerInboundMessage =
  | WorkerProbeRequest
  | WorkerVerifyRequest
  | WorkerBenchmarkGpuRequest
  | WorkerCancelRequest;

export interface WorkerProgressEvent {
  type: "progress";
  requestId: string;
  stage: string;
  percent: number;
  detail: string;
}

export interface WorkerCapabilitiesEvent {
  type: "capabilities";
  requestId: string;
  capabilities: RuntimeCapabilityRecord[];
  timingsMs: {
    wasmCompileInitMs: number;
    gpuProbeMs: number;
  };
}

export interface WorkerVideoSegment {
  segment_index: number;
  start_us: number;
  end_us: number;
  kind: "CANDIDATE" | "UNKNOWN_UNSAMPLED" | "INTACT_SAMPLED";
  label: string;
  severity: string;
}

export interface WorkerVideoSummary {
  metadata: Record<string, unknown>;
  demuxIndexSummary: {
    codec_string: string;
    total_samples: number;
    sampled_indices: number[];
  } | null;
  webCodecsSupported: boolean;
  webCodecsUsed: boolean;
  webCodecsFailureReason: string | null;
  decodedFramesCount: number;
  sampledIntervals: Array<{
    start_us: number;
    end_us: number;
    sampled: boolean;
    frame_indices: number[];
    peak_residual?: number;
  }>;
  frameDiagnostics: Array<{
    sample_index: number;
    pts_us: number;
    mean_luma: number;
    luma_diff: number;
    temporal_residual: number;
  }>;
  candidates: WorkerVideoSegment[];
  telemetryNote: string;
}

export interface WorkerVerifyResultEvent {
  type: "verify_result";
  requestId: string;
  ingestion: Record<string, unknown>;
  c2pa: Record<string, unknown>;
  spatial: Record<string, unknown> | null;
  reconciliation: Record<string, unknown>;
  schedulerPlan: Record<string, unknown>;
  watermarkResult: Record<string, unknown> | null;
  videoSummary?: WorkerVideoSummary | null;
  capabilities: RuntimeCapabilityRecord[];
  stageTimingsMs: Record<string, number>;
  telemetry: {
    crossOriginIsolated: boolean;
    threadingMode: "single_threaded_fallback" | "shared_memory_multi_thread";
    jsHeapUsedBytes: number | null;
    gpuMemoryMeasured: false;
    gpuMemoryNote: string;
  };
}

export interface WorkerGpuBenchResultEvent {
  type: "gpu_bench_result";
  requestId: string;
  result: Record<string, unknown>;
}

export interface WorkerErrorEvent {
  type: "error";
  requestId: string;
  code: string;
  detail: string;
  cancelled: boolean;
}

export type WorkerOutboundMessage =
  | WorkerProgressEvent
  | WorkerCapabilitiesEvent
  | WorkerVerifyResultEvent
  | WorkerGpuBenchResultEvent
  | WorkerErrorEvent;

export interface BrowserJobClientOptions {
  workerScriptUrl: string;
  maxQueueSize?: number;
}

interface PendingJob {
  resolve: (ev: WorkerOutboundMessage) => void;
  reject: (err: Error) => void;
  onProgress?: (ev: WorkerProgressEvent) => void;
}

/** UI-thread manager keeping heavy WASM/WebGPU off the main thread with hard queue caps & worker termination cancel. */
export class CryptolensWorkerClient {
  private worker: Worker | null = null;
  private readonly pending = new Map<string, PendingJob>();
  private readonly maxQueueSize: number;
  private readonly workerScriptUrl: string;
  private seq = 0;

  constructor(opts: BrowserJobClientOptions) {
    this.workerScriptUrl = opts.workerScriptUrl;
    this.maxQueueSize = opts.maxQueueSize ?? 4;
  }

  private ensureWorker(): Worker {
    if (this.worker) return this.worker;
    const w = new Worker(this.workerScriptUrl, { type: "module" });
    w.onmessage = (event: MessageEvent<WorkerOutboundMessage>) => {
      const msg = event.data;
      if (!msg || typeof msg !== "object" || typeof msg.requestId !== "string") return;
      const entry = this.pending.get(msg.requestId);
      if (!entry) return;
      if (msg.type === "progress") {
        entry.onProgress?.(msg);
        return;
      }
      this.pending.delete(msg.requestId);
      if (msg.type === "error") {
        entry.reject(new Error(`${msg.code}: ${msg.detail}`));
      } else {
        entry.resolve(msg);
      }
    };
    w.onerror = (err) => {
      for (const [id, job] of this.pending.entries()) {
        this.pending.delete(id);
        job.reject(new Error(`WORKER_CRASHED: ${err.message || "Worker disconnected"}`));
      }
      this.terminateAndReset();
    };
    this.worker = w;
    return w;
  }

  public get activeQueueDepth(): number {
    return this.pending.size;
  }

  public nextRequestId(prefix = "req"): string {
    this.seq += 1;
    return `${prefix}-${Date.now()}-${this.seq}`;
  }

  public async probeCapabilities(): Promise<WorkerCapabilitiesEvent> {
    const requestId = this.nextRequestId("probe");
    const res = await this.dispatch({ type: "probe_capabilities", requestId }, []);
    if (res.type !== "capabilities") {
      throw new Error("UNEXPECTED_RESPONSE_TYPE");
    }
    return res;
  }

  public async runVerify(
    req: Omit<WorkerVerifyRequest, "type" | "requestId">,
    signal?: AbortSignal,
    onProgress?: (ev: WorkerProgressEvent) => void
  ): Promise<WorkerVerifyResultEvent> {
    if (signal?.aborted) {
      throw new Error("CANCELLED: aborted before queue dispatch");
    }
    const requestId = this.nextRequestId("verify");
    const transfers: Transferable[] = [req.assetBytes];
    if (req.referenceC2paBytes) transfers.push(req.referenceC2paBytes);
    if (req.modelBytes) transfers.push(req.modelBytes);

    const onAbort = () => {
      this.cancelRequest(requestId, true);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const res = await this.dispatch(
        { type: "verify_media", requestId, ...req },
        transfers,
        onProgress
      );
      if (res.type !== "verify_result") {
        throw new Error("UNEXPECTED_RESPONSE_TYPE");
      }
      return res;
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  public async runGpuBenchmark(
    req: Omit<WorkerBenchmarkGpuRequest, "type" | "requestId">
  ): Promise<WorkerGpuBenchResultEvent> {
    const requestId = this.nextRequestId("gpubench");
    const transfers: Transferable[] = req.modelBytes ? [req.modelBytes] : [];
    const res = await this.dispatch({ type: "benchmark_webgpu", requestId, ...req }, transfers);
    if (res.type !== "gpu_bench_result") {
      throw new Error("UNEXPECTED_RESPONSE_TYPE");
    }
    return res;
  }

  public cancelRequest(requestId: string, hardTerminate = false): void {
    const pending = this.pending.get(requestId);
    if (pending) {
      this.pending.delete(requestId);
      pending.reject(new Error("CANCELLED: verification job aborted by caller"));
    }
    if (hardTerminate) {
      this.terminateAndReset();
    } else if (this.worker) {
      this.worker.postMessage({ type: "cancel", requestId } satisfies WorkerCancelRequest);
    }
  }

  public terminateAndReset(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    for (const [id, job] of this.pending.entries()) {
      this.pending.delete(id);
      job.reject(new Error("WORKER_TERMINATED: job reset cleanly"));
    }
  }

  private dispatch(
    msg: WorkerInboundMessage,
    transfers: Transferable[],
    onProgress?: (ev: WorkerProgressEvent) => void
  ): Promise<WorkerOutboundMessage> {
    if (this.pending.size >= this.maxQueueSize) {
      return Promise.reject(
        new Error(`QUEUE_FULL: activeQueue=${this.pending.size} >= maxQueueSize=${this.maxQueueSize}`)
      );
    }
    const worker = this.ensureWorker();
    return new Promise((resolve, reject) => {
      this.pending.set(msg.requestId, { resolve, reject, onProgress });
      worker.postMessage(msg, transfers);
    });
  }
}
