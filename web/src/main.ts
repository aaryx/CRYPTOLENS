import { BROWSER_MODEL_REGISTRY } from "./model_registry.js";
import {
  CryptolensWorkerClient,
  type ExecutionProfile,
  type WorkerVerifyResultEvent,
  type WorkerVideoSegment,
} from "./protocol.js";

const workerUrl = new URL("./worker.js", import.meta.url).toString();
const client = new CryptolensWorkerClient({ workerScriptUrl: workerUrl, maxQueueSize: 4 });

let currentAbort: AbortController | null = null;
let lastResult: WorkerVerifyResultEvent | null = null;

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required DOM element #${id}`);
  return el as T;
}

const mediaInput = byId<HTMLInputElement>("mediaInput");
const profileSelect = byId<HTMLSelectElement>("profileSelect");
const allowWebGpu = byId<HTMLInputElement>("allowWebGpu");
const anchorPem = byId<HTMLTextAreaElement>("anchorPem");
const spatialProofJson = byId<HTMLTextAreaElement>("spatialProofJson");
const modelInput = byId<HTMLInputElement>("modelInput");
const probeBtn = byId<HTMLButtonElement>("probeBtn");
const runBtn = byId<HTMLButtonElement>("runBtn");
const cancelBtn = byId<HTMLButtonElement>("cancelBtn");
const exportBtn = byId<HTMLButtonElement>("exportBtn");
const statusLine = byId<HTMLElement>("statusLine");
const axesSummary = byId<HTMLElement>("axesSummary");
const capabilitiesOut = byId<HTMLPreElement>("capabilitiesOut");
const verdictOut = byId<HTMLPreElement>("verdictOut");
const previewCanvas = byId<HTMLCanvasElement>("previewCanvas");
const videoPreview = byId<HTMLVideoElement>("videoPreview");
const timelineContainer = byId<HTMLDivElement>("timelineContainer");
let activeVideoObjectUrl: string | null = null;

function setTextSafe(target: HTMLElement, text: string): void {
  target.textContent = text;
}

async function drawPreview(bytes: Uint8Array, ext: string, spatial: Record<string, unknown> | null): Promise<void> {
  const ctx = previewCanvas.getContext("2d");
  if (!ctx) return;
  ctx.clearRect(0, 0, previewCanvas.width, previewCanvas.height);
  try {
    const mime = ext === "png" ? "image/png" : "image/jpeg";
    const bmp = await createImageBitmap(new Blob([new Uint8Array(bytes)], { type: mime }));
    previewCanvas.width = Math.min(512, bmp.width);
    previewCanvas.height = Math.round((bmp.height / bmp.width) * previewCanvas.width);
    ctx.drawImage(bmp, 0, 0, previewCanvas.width, previewCanvas.height);
    bmp.close();

    const spMap = (spatial && typeof spatial.spatial_map === "object" && spatial.spatial_map !== null
      ? spatial.spatial_map
      : spatial) as Record<string, unknown> | null;
    if (spMap && Array.isArray(spMap.mismatched_coords)) {
      ctx.strokeStyle = "#f87171";
      ctx.fillStyle = "rgba(248, 113, 113, 0.30)";
      ctx.lineWidth = 2;
      const wImg = Number(spMap.width ?? previewCanvas.width);
      const hImg = Number(spMap.height ?? previewCanvas.height);
      const tileW = Number(spMap.tile_w ?? 32);
      const tileH = Number(spMap.tile_h ?? 32);
      const sx = previewCanvas.width / wImg;
      const sy = previewCanvas.height / hImg;
      for (const coord of spMap.mismatched_coords as Array<[number, number]>) {
        const row = Number(coord[0] ?? 0);
        const col = Number(coord[1] ?? 0);
        const x = col * tileW * sx;
        const y = row * tileH * sy;
        const w = tileW * sx;
        const h = tileH * sy;
        ctx.fillRect(x, y, w, h);
        ctx.strokeRect(x, y, w, h);
      }
    }
  } catch {
    setTextSafe(axesSummary, "Malformed media preview skipped cleanly (untrusted bytes not rendered).");
  }
}

probeBtn.addEventListener("click", async () => {
  setTextSafe(statusLine, "Probing WASM SIMD, crossOriginIsolated, and WebGPU adapter...");
  try {
    const res = await client.probeCapabilities();
    setTextSafe(capabilitiesOut, JSON.stringify(res, null, 2));
    setTextSafe(statusLine, "Capability probe complete.");
  } catch (err) {
    setTextSafe(statusLine, `Capability probe failed: ${err instanceof Error ? err.message : String(err)}`);
  }
});

cancelBtn.addEventListener("click", () => {
  currentAbort?.abort();
});

exportBtn.addEventListener("click", () => {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "cryptolens-browser-verification-report.json";
  a.click();
  URL.revokeObjectURL(url);
});

function renderVideoTimeline(segments: WorkerVideoSegment[]): void {
  while (timelineContainer.firstChild) {
    timelineContainer.removeChild(timelineContainer.firstChild);
  }
  if (!segments.length) {
    timelineContainer.hidden = true;
    return;
  }
  timelineContainer.hidden = false;
  for (const seg of segments) {
    const btn = document.createElement("button");
    btn.type = "button";
    const cls =
      seg.kind === "CANDIDATE"
        ? "timeline-chip candidate"
        : seg.kind === "UNKNOWN_UNSAMPLED"
          ? "timeline-chip unsampled"
          : "timeline-chip";
    btn.className = cls;
    const sSec = (seg.start_us / 1_000_000).toFixed(2);
    const eSec = (seg.end_us / 1_000_000).toFixed(2);
    btn.textContent = `[${sSec}s-${eSec}s] ${seg.kind}: ${seg.label}`;
    btn.addEventListener("click", () => {
      if (!videoPreview.hidden) {
        videoPreview.currentTime = seg.start_us / 1_000_000;
      }
      setTextSafe(statusLine, `Seeked timeline segment ${seg.segment_index} (${sSec}s).`);
    });
    timelineContainer.appendChild(btn);
  }
}

runBtn.addEventListener("click", async () => {
  const file = mediaInput.files?.[0];
  if (!file) {
    setTextSafe(statusLine, "Select a local JPEG, PNG, or MP4 file first.");
    return;
  }
  const bytes = await file.arrayBuffer();
  const ext = file.name.split(".").pop()?.toLowerCase() ?? "";
  let modelBytes: ArrayBuffer | null = null;
  let expectedModelSha256: string | null = null;
  const modelFile = modelInput.files?.[0];
  if (modelFile) {
    modelBytes = await modelFile.arrayBuffer();
    expectedModelSha256 = BROWSER_MODEL_REGISTRY["trustmark-q-decoder"]?.sha256 ?? null;
  }

  if (activeVideoObjectUrl) {
    URL.revokeObjectURL(activeVideoObjectUrl);
    activeVideoObjectUrl = null;
  }
  if (ext === "mp4") {
    previewCanvas.hidden = true;
    videoPreview.hidden = false;
    activeVideoObjectUrl = URL.createObjectURL(file);
    videoPreview.src = activeVideoObjectUrl;
    renderVideoTimeline([]);
  } else {
    videoPreview.hidden = true;
    videoPreview.removeAttribute("src");
    previewCanvas.hidden = false;
    timelineContainer.hidden = true;
    await drawPreview(new Uint8Array(bytes.slice(0)), ext, null);
  }

  currentAbort = new AbortController();
  cancelBtn.disabled = false;
  runBtn.disabled = true;
  exportBtn.disabled = true;

  try {
    const res = await client.runVerify(
      {
        profile: profileSelect.value as ExecutionProfile,
        assetBytes: bytes,
        fileName: file.name,
        extensionHint: ext,
        anchorPem: anchorPem.value,
        spatialProofJson: spatialProofJson.value.trim() ? spatialProofJson.value.trim() : null,
        referenceC2paBytes: null,
        researchProfile: true,
        validationEpoch: 0,
        allowWebGpu: allowWebGpu.checked,
        modelBytes,
        expectedModelSha256,
      },
      currentAbort.signal,
      (ev) => setTextSafe(statusLine, `[${ev.percent}%] ${ev.stage}: ${ev.detail}`)
    );
    lastResult = res;
    exportBtn.disabled = false;
    setTextSafe(capabilitiesOut, JSON.stringify({ capabilities: res.capabilities, telemetry: res.telemetry }, null, 2));
    setTextSafe(
      verdictOut,
      JSON.stringify(
        {
          ingestion: res.ingestion,
          c2pa_status: res.c2pa,
          reconciliation: res.reconciliation,
          schedulerPlan: res.schedulerPlan,
          watermarkResult: res.watermarkResult,
          videoSummary: res.videoSummary ?? null,
          stageTimingsMs: res.stageTimingsMs,
        },
        null,
        2
      )
    );
    const sel = (res.reconciliation as Record<string, unknown>).selective_decision as
      | Record<string, unknown>
      | undefined;
    const decision = sel?.decision ?? "UNKNOWN";
    setTextSafe(axesSummary, `Reconciliation Decision: ${String(decision)}`);
    if (res.videoSummary) {
      renderVideoTimeline(res.videoSummary.candidates);
    } else if (res.spatial) {
      await drawPreview(new Uint8Array(await file.arrayBuffer()), ext, res.spatial);
    }
    setTextSafe(statusLine, "Local verification complete.");
  } catch (err) {
    setTextSafe(statusLine, `Verification aborted/failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    cancelBtn.disabled = true;
    runBtn.disabled = false;
    currentAbort = null;
  }
});

// Expose read-only hook for automated Playwright harness assertions
(window as unknown as { __cryptolensClient?: CryptolensWorkerClient }).__cryptolensClient = client;
