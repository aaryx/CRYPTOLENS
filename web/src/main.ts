import {
  buildUnifiedAuditReportFromWorker,
  renderEscapedAuditHtml,
  sanitizeBasename,
  type UnifiedAuditReportTs,
} from "./audit_adapter.js";
import { BROWSER_MODEL_REGISTRY, sha256PrefixedBytes } from "./model_registry.js";
import {
  CryptolensWorkerClient,
  type ExecutionProfile,
  type WorkerVerifyResultEvent,
  type WorkerVideoSegment,
} from "./protocol.js";

const workerUrl = new URL("./worker.js", import.meta.url).toString();
const client = new CryptolensWorkerClient({ workerScriptUrl: workerUrl, maxQueueSize: 4 });

const MAX_LOCAL_MEDIA_BYTES = 64 * 1024 * 1024;
const ALLOWED_EXTS = new Set(["jpg", "jpeg", "png", "mp4"]);

let currentAbort: AbortController | null = null;
let lastResult: WorkerVerifyResultEvent | null = null;
let lastAuditReport: UnifiedAuditReportTs | null = null;
let lastMediaBytes: Uint8Array | null = null;
let lastMediaExt = "png";
let lastSourceFileName = "media";
let lastSourceCaptureCaveat: string | null = null;
let activeVideoObjectUrl: string | null = null;
let handedOffBlobBytes: ArrayBuffer | null = null;
let sessionBundleKeyPair: CryptoKeyPair | null = null;
let sessionBundleSpkiPem: string | null = null;

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required DOM element #${id}`);
  return el as T;
}

const dropZone = byId<HTMLDivElement>("dropZone");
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
const exportHtmlBtn = byId<HTMLButtonElement>("exportHtmlBtn");
const exportBundleBtn = byId<HTMLButtonElement>("exportBundleBtn");
const exportHeatmapBtn = byId<HTMLButtonElement>("exportHeatmapBtn");
const overlayToggle = byId<HTMLInputElement>("overlayToggle");
const overlayOpacity = byId<HTMLInputElement>("overlayOpacity");
const viewerZoom = byId<HTMLSelectElement>("viewerZoom");
const statusLine = byId<HTMLElement>("statusLine");
const axesSummary = byId<HTMLElement>("axesSummary");
const samplingCoverageText = byId<HTMLElement>("samplingCoverageText");
const capabilitiesOut = byId<HTMLPreElement>("capabilitiesOut");
const verdictOut = byId<HTMLPreElement>("verdictOut");
const spatialVideoDetailsOut = byId<HTMLPreElement>("spatialVideoDetailsOut");
const previewCanvas = byId<HTMLCanvasElement>("previewCanvas");
const videoPreview = byId<HTMLVideoElement>("videoPreview");
const timelineContainer = byId<HTMLDivElement>("timelineContainer");
const warningTiersOut = byId<HTMLDivElement>("warningTiersOut");
const modelStatusOut = byId<HTMLPreElement>("modelStatusOut");
const cliCreatorCmdOut = byId<HTMLTextAreaElement>("cliCreatorCmdOut");
const genBundleKeyBtn = byId<HTMLButtonElement>("genBundleKeyBtn");
const creatorKeyStatusOut = byId<HTMLPreElement>("creatorKeyStatusOut");
const handoffBanner = byId<HTMLDivElement>("handoffBanner");
const handoffInfoText = byId<HTMLDivElement>("handoffInfoText");
const decodeDataHandoffBtn = byId<HTMLButtonElement>("decodeDataHandoffBtn");
const dismissHandoffBtn = byId<HTMLButtonElement>("dismissHandoffBtn");

const badgeC2pa = byId<HTMLElement>("badgeC2pa");
const descC2pa = byId<HTMLElement>("descC2pa");
const badgeIntegrity = byId<HTMLElement>("badgeIntegrity");
const descIntegrity = byId<HTMLElement>("descIntegrity");
const badgeWatermark = byId<HTMLElement>("badgeWatermark");
const descWatermark = byId<HTMLElement>("descWatermark");
const badgeSpatial = byId<HTMLElement>("badgeSpatial");
const descSpatial = byId<HTMLElement>("descSpatial");
const badgeTemporal = byId<HTMLElement>("badgeTemporal");
const descTemporal = byId<HTMLElement>("descTemporal");

function setTextSafe(target: HTMLElement, text: string): void {
  target.textContent = text;
}

function revokeActiveVideoUrl(): void {
  if (activeVideoObjectUrl) {
    URL.revokeObjectURL(activeVideoObjectUrl);
    activeVideoObjectUrl = null;
  }
}

window.addEventListener("beforeunload", () => {
  revokeActiveVideoUrl();
});

// Tab switching (pure hidden-attribute toggling)
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".tab-btn"));
const tabPanelIds = [
  "tabVerify",
  "tabProvenance",
  "tabSpatialVideo",
  "tabCreator",
  "tabModels",
  "tabAbout",
];
for (const btn of tabButtons) {
  btn.addEventListener("click", () => {
    const targetId = btn.dataset.tab;
    for (const b of tabButtons) {
      b.setAttribute("aria-selected", b === btn ? "true" : "false");
    }
    for (const pid of tabPanelIds) {
      byId<HTMLElement>(pid).hidden = pid !== targetId;
    }
  });
}

setTextSafe(modelStatusOut, JSON.stringify(BROWSER_MODEL_REGISTRY, null, 2));
cliCreatorCmdOut.value =
  'cryptolens creator sign --input "<source.png>" --output "<signed_new.png>" --cert "<chain.pem>" --key "<key.pkcs8.pem>" --passphrase-stdin --embed-spatial --receipt-dir "<bundle_dir>"';

function setPill(el: HTMLElement, label: string, tone: "valid" | "invalid" | "review" | "neutral"): void {
  setTextSafe(el, label);
  el.className = tone === "neutral" ? "pill" : `pill ${tone}`;
}

function mapCardTone(status: string): "valid" | "invalid" | "review" | "neutral" {
  if (status === "valid") return "valid";
  if (status === "invalid") return "invalid";
  if (status === "review_recommended" || status === "inconclusive") return "review";
  return "neutral";
}

function renderAuditCardsAndWarnings(report: UnifiedAuditReportTs): void {
  setPill(badgeC2pa, report.cryptographic_provenance.status, mapCardTone(report.cryptographic_provenance.status));
  setTextSafe(
    descC2pa,
    `Manifest=${report.cryptographic_provenance.manifest_present}, Trust=${report.cryptographic_provenance.trust_state}. Valid sig proves key possession only, not factual truth.`
  );

  const bStat = report.cryptographic_provenance.content_binding_status;
  setPill(badgeIntegrity, bStat, bStat === "intact" ? "valid" : bStat === "broken" ? "invalid" : "neutral");
  setTextSafe(
    descIntegrity,
    `Hard binding=${bStat}. Missing provenance is never treated as proof of forgery.`
  );

  setPill(badgeWatermark, report.proactive_watermarks.status, mapCardTone(report.proactive_watermarks.status));
  setTextSafe(
    descWatermark,
    report.proactive_watermarks.notes[0] ?? "Advisory proactive watermark signal only."
  );

  setPill(badgeSpatial, report.spatial_forensics.status, mapCardTone(report.spatial_forensics.status));
  setTextSafe(
    descSpatial,
    `${report.spatial_forensics.cryptographic_tile_status}. Heuristic maps are NOT calibrated probabilities.`
  );

  setPill(badgeTemporal, report.temporal_forensics.status, mapCardTone(report.temporal_forensics.status));
  setTextSafe(
    descTemporal,
    report.media.media_type === "video"
      ? `Sampled=${report.temporal_forensics.sampled_frames}, Coverage=${((report.temporal_forensics.frame_coverage_ratio ?? 0) * 100).toFixed(1)}%, calibrated_video_score=null.`
      : "Static image: temporal pipeline not applicable."
  );

  while (warningTiersOut.firstChild) {
    warningTiersOut.removeChild(warningTiersOut.firstChild);
  }
  const addTier = (cls: string, label: string, items: string[]) => {
    for (const txt of items) {
      const div = document.createElement("div");
      div.className = `tier-item ${cls}`;
      div.textContent = `[${label}] ${txt}`;
      warningTiersOut.appendChild(div);
    }
  };
  addTier("crypto", "VERIFIED CRYPTOGRAPHIC FAILURE", report.warning_tiers.verified_cryptographic_failures);
  addTier("review", "REVIEW-WORTHY HEURISTIC SIGNAL", report.warning_tiers.review_worthy_findings);
  addTier("benign", "POSSIBLE BENIGN EXPLANATION", report.warning_tiers.benign_explanations);
  if (!warningTiersOut.firstChild) {
    const empty = document.createElement("div");
    empty.className = "tier-item";
    empty.textContent = "No failures or review signals recorded; see epistemic disclosures in About & Privacy.";
    warningTiersOut.appendChild(empty);
  }
}

async function drawPreview(bytes: Uint8Array, ext: string, spatial: Record<string, unknown> | null): Promise<void> {
  const ctx = previewCanvas.getContext("2d");
  if (!ctx) return;
  ctx.clearRect(0, 0, previewCanvas.width, previewCanvas.height);
  try {
    const mime = ext === "png" ? "image/png" : "image/jpeg";
    const bmp = await createImageBitmap(new Blob([new Uint8Array(bytes)], { type: mime }));
    const zoomVal = viewerZoom.value;
    const scaleFactor = zoomVal === "fit" ? Math.min(1, 512 / bmp.width) : Number(zoomVal);
    previewCanvas.width = Math.max(16, Math.round(bmp.width * scaleFactor));
    previewCanvas.height = Math.max(16, Math.round(bmp.height * scaleFactor));
    ctx.drawImage(bmp, 0, 0, previewCanvas.width, previewCanvas.height);
    bmp.close();

    const spMap = (spatial && typeof spatial.spatial_map === "object" && spatial.spatial_map !== null
      ? spatial.spatial_map
      : spatial) as Record<string, unknown> | null;
    if (spMap && Array.isArray(spMap.mismatched_coords) && overlayToggle.checked) {
      const alpha = Math.max(0, Math.min(1, Number(overlayOpacity.value) / 100));
      ctx.strokeStyle = "#f87171";
      ctx.fillStyle = `rgba(248, 113, 113, ${alpha.toFixed(2)})`;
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
      exportHeatmapBtn.disabled = false;
    } else {
      exportHeatmapBtn.disabled = true;
    }
  } catch {
    setTextSafe(axesSummary, "Malformed media preview skipped cleanly (untrusted bytes not rendered).");
  }
}

overlayToggle.addEventListener("change", () => {
  if (lastMediaBytes && lastMediaExt !== "mp4") {
    void drawPreview(lastMediaBytes, lastMediaExt, lastResult?.spatial ?? null);
  }
});
overlayOpacity.addEventListener("input", () => {
  if (lastMediaBytes && lastMediaExt !== "mp4") {
    void drawPreview(lastMediaBytes, lastMediaExt, lastResult?.spatial ?? null);
  }
});
viewerZoom.addEventListener("change", () => {
  if (lastMediaBytes && lastMediaExt !== "mp4") {
    void drawPreview(lastMediaBytes, lastMediaExt, lastResult?.spatial ?? null);
  }
});

exportHeatmapBtn.addEventListener("click", () => {
  previewCanvas.toBlob((blob) => {
    if (!blob) return;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${sanitizeBasename(lastSourceFileName)}.spatial_overlay.png`;
    a.click();
    URL.revokeObjectURL(url);
  }, "image/png");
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

async function runVerificationPipeline(
  rawBuffer: ArrayBuffer,
  fileName: string,
  extHint: string,
  captureCaveat: string | null = null
): Promise<void> {
  const ext = extHint.toLowerCase();
  if (!ALLOWED_EXTS.has(ext)) {
    setTextSafe(statusLine, `UNSUPPORTED_FORMAT: '.${ext || "unknown"}' is excluded (only JPEG, PNG, MP4 allowed).`);
    return;
  }
  if (rawBuffer.byteLength === 0 || rawBuffer.byteLength > MAX_LOCAL_MEDIA_BYTES) {
    setTextSafe(statusLine, `BOUNDS_REJECTED: file size (${rawBuffer.byteLength} bytes) outside 1..=${MAX_LOCAL_MEDIA_BYTES}.`);
    return;
  }

  let modelBytes: ArrayBuffer | null = null;
  let expectedModelSha256: string | null = null;
  const modelFile = modelInput.files?.[0];
  if (modelFile) {
    modelBytes = await modelFile.arrayBuffer();
    expectedModelSha256 = BROWSER_MODEL_REGISTRY["trustmark-q-decoder"]?.sha256 ?? null;
  }

  lastMediaBytes = new Uint8Array(rawBuffer.slice(0));
  lastMediaExt = ext;
  lastSourceFileName = fileName;
  lastSourceCaptureCaveat = captureCaveat;

  revokeActiveVideoUrl();
  if (ext === "mp4") {
    previewCanvas.hidden = true;
    videoPreview.hidden = false;
    activeVideoObjectUrl = URL.createObjectURL(new Blob([new Uint8Array(lastMediaBytes)], { type: "video/mp4" }));
    videoPreview.src = activeVideoObjectUrl;
    renderVideoTimeline([]);
    setTextSafe(samplingCoverageText, "Decoding bounded H.264/AVC prefix via WebCodecs...");
  } else {
    videoPreview.hidden = true;
    videoPreview.removeAttribute("src");
    previewCanvas.hidden = false;
    timelineContainer.hidden = true;
    setTextSafe(samplingCoverageText, "Static image analysis (temporal timeline N/A).");
    await drawPreview(lastMediaBytes, ext, null);
  }

  currentAbort = new AbortController();
  cancelBtn.disabled = false;
  runBtn.disabled = true;
  exportBtn.disabled = true;
  exportHtmlBtn.disabled = true;
  exportBundleBtn.disabled = true;

  try {
    const res = await client.runVerify(
      {
        profile: profileSelect.value as ExecutionProfile,
        assetBytes: rawBuffer,
        fileName,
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
    const audit = buildUnifiedAuditReportFromWorker(res, {
      profile: profileSelect.value as ExecutionProfile,
      sourceFileName: fileName,
      redacted: true,
      sourceCaptureCaveat: lastSourceCaptureCaveat,
    });
    lastAuditReport = audit;

    exportBtn.disabled = false;
    exportHtmlBtn.disabled = false;
    exportBundleBtn.disabled = false;
    renderAuditCardsAndWarnings(audit);

    setTextSafe(capabilitiesOut, JSON.stringify({ capabilities: res.capabilities, telemetry: res.telemetry }, null, 2));
    setTextSafe(verdictOut, JSON.stringify(audit, null, 2));
    setTextSafe(
      spatialVideoDetailsOut,
      JSON.stringify({ spatial: res.spatial, videoSummary: res.videoSummary ?? null }, null, 2)
    );
    const sel = (res.reconciliation as Record<string, unknown>).selective_decision as
      | Record<string, unknown>
      | undefined;
    const decision = sel?.decision ?? audit.summary.verdict_class;
    setTextSafe(axesSummary, `Verdict Class: ${audit.summary.verdict_class} (${String(decision)})`);
    if (res.videoSummary) {
      const tot = res.videoSummary.demuxIndexSummary?.total_samples ?? 0;
      setTextSafe(
        samplingCoverageText,
        `Decoded ${res.videoSummary.decodedFramesCount}/${tot} samples (${tot > 0 ? ((res.videoSummary.decodedFramesCount / tot) * 100).toFixed(1) : "0.0"}% sampled; remaining intervals explicit UNKNOWN_UNSAMPLED).`
      );
      renderVideoTimeline(res.videoSummary.candidates);
    } else if (res.spatial && lastMediaBytes) {
      await drawPreview(lastMediaBytes, ext, res.spatial);
    }
    setTextSafe(statusLine, "Local verification complete.");
  } catch (err) {
    setTextSafe(statusLine, `Verification aborted/failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    cancelBtn.disabled = true;
    runBtn.disabled = false;
    currentAbort = null;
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
  if (!lastAuditReport) return;
  const blob = new Blob([JSON.stringify(lastAuditReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "cryptolens-audit-report.v1.json";
  a.click();
  URL.revokeObjectURL(url);
});

exportHtmlBtn.addEventListener("click", () => {
  if (!lastAuditReport) return;
  const html = renderEscapedAuditHtml(lastAuditReport);
  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "cryptolens-audit-report.html";
  a.click();
  URL.revokeObjectURL(url);
});

exportBundleBtn.addEventListener("click", async () => {
  if (!lastAuditReport) return;
  const repBytes = new TextEncoder().encode(JSON.stringify(lastAuditReport, null, 2));
  const repDigest = await sha256PrefixedBytes(repBytes.buffer);
  const htmlStr = renderEscapedAuditHtml(lastAuditReport);
  const htmlBytes = new TextEncoder().encode(htmlStr);
  const htmlDigest = await sha256PrefixedBytes(htmlBytes.buffer);
  const integrityMode = sessionBundleKeyPair
    ? "signed_es256_report_attestation"
    : "unsigned_hash_manifest";
  const manifest: Record<string, unknown> = {
    schema_version: "cryptolens.evidence_bundle.v1",
    bundle_id: `bundle-${lastAuditReport.report_id.replace(/^report-/, "")}`,
    created_at: new Date().toISOString(),
    source_media: {
      asset_id: lastAuditReport.media.asset_id,
      format: lastAuditReport.media.format,
      file_size_bytes: lastAuditReport.media.file_size_bytes,
      media_retained: false,
    },
    audit_report_digest: repDigest,
    artifacts: [
      {
        relative_path: "audit_report.json",
        role: "audit_report_json",
        sha256: repDigest,
        size_bytes: repBytes.byteLength,
      },
      {
        relative_path: "audit_report.html",
        role: "audit_report_html",
        sha256: htmlDigest,
        size_bytes: htmlBytes.byteLength,
      },
    ],
    engine: {
      product_version: lastAuditReport.engine.product_version,
      model_versions: lastAuditReport.engine.model_versions,
    },
    integrity_mode: integrityMode,
    bundle_signature: null,
    legal_disclaimer:
      "Cryptographic digest/signature attests strictly to exported report integrity; NOT legal notarization or media truthfulness.",
  };

  if (sessionBundleKeyPair?.privateKey && sessionBundleSpkiPem) {
    const unsignedObj = {
      artifacts: manifest.artifacts,
      audit_report_digest: manifest.audit_report_digest,
      bundle_id: manifest.bundle_id,
      created_at: manifest.created_at,
      engine: manifest.engine,
      integrity_mode: manifest.integrity_mode,
      legal_disclaimer: manifest.legal_disclaimer,
      schema_version: manifest.schema_version,
      source_media: manifest.source_media,
    };
    const payload = new TextEncoder().encode(JSON.stringify(unsignedObj));
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      sessionBundleKeyPair.privateKey,
      payload
    );
    const sigHex = Array.from(new Uint8Array(sigBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    manifest.bundle_signature = {
      algorithm: "ES256",
      digest_sha256: await sha256PrefixedBytes(payload.buffer),
      signature_hex: sigHex,
      signer_public_key_spki_pem: sessionBundleSpkiPem,
      trust_scope: "REPORT_INTEGRITY_ONLY",
      note: "Browser non-exportable WebCrypto P-256 attestation over canonical unsigned bundle manifest fields.",
    };
  }

  const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "cryptolens-bundle-manifest.v1.json";
  a.click();
  URL.revokeObjectURL(url);
});

genBundleKeyBtn.addEventListener("click", async () => {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  );
  const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
  const b64 = btoa(String.fromCharCode(...new Uint8Array(spki)));
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g)?.join("\n") ?? b64}\n-----END PUBLIC KEY-----\n`;
  sessionBundleKeyPair = kp;
  sessionBundleSpkiPem = pem;
  setTextSafe(
    creatorKeyStatusOut,
    `Generated non-exportable WebCrypto ES256 report-attestation key in volatile memory only:\n${pem}`
  );
});

dropZone.addEventListener("dragover", (ev) => {
  ev.preventDefault();
  dropZone.classList.add("drag-over");
});
dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("drag-over");
});
dropZone.addEventListener("drop", async (ev) => {
  ev.preventDefault();
  dropZone.classList.remove("drag-over");
  const f = ev.dataTransfer?.files?.[0];
  if (!f) return;
  const buf = await f.arrayBuffer();
  const ext = f.name.split(".").pop()?.toLowerCase() ?? "";
  await runVerificationPipeline(buf, f.name, ext);
});

runBtn.addEventListener("click", async () => {
  const file = mediaInput.files?.[0];
  if (!file) {
    setTextSafe(statusLine, "Select a local JPEG, PNG, or MP4 file first.");
    return;
  }
  const bytes = await file.arrayBuffer();
  const ext = file.name.split(".").pop()?.toLowerCase() ?? "";
  await runVerificationPipeline(bytes, file.name, ext);
});

dismissHandoffBtn.addEventListener("click", () => {
  handoffBanner.hidden = true;
  handedOffBlobBytes = null;
});

decodeDataHandoffBtn.addEventListener("click", async () => {
  if (!handedOffBlobBytes) return;
  await runVerificationPipeline(
    handedOffBlobBytes,
    "active_tab_capture.png",
    "png",
    lastSourceCaptureCaveat
  );
});

async function checkExtensionHandoff(): Promise<void> {
  const extApi = (globalThis as unknown as {
    chrome?: {
      storage?: {
        session?: {
          get?(k: string): Promise<Record<string, unknown>>;
          remove?(k: string): Promise<void>;
        };
      };
    };
  }).chrome;
  if (!extApi?.storage?.session?.get) return;
  const params = new URLSearchParams(window.location.search);
  if (!params.has("handoff") && !params.has("screenshot")) return;
  const stored = await extApi.storage.session.get("cryptolens_last_handoff");
  const rec = stored.cryptolens_last_handoff as Record<string, unknown> | undefined;
  if (!rec) return;
  void extApi.storage.session.remove?.("cryptolens_last_handoff");

  handoffBanner.hidden = false;
  if (rec.kind === "active_tab_screenshot_capture" && typeof rec.dataUrl === "string") {
    const prefix = "data:image/png;base64,";
    if (rec.dataUrl.startsWith(prefix)) {
      const b64 = rec.dataUrl.slice(prefix.length);
      const bin = atob(b64);
      const arr = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
      handedOffBlobBytes = arr.buffer;
      lastSourceCaptureCaveat =
        "CAPTURE_IS_RENDERED_SCREENSHOT_NOT_ORIGINAL: Active-tab capture inspects re-encoded browser pixels and cannot verify original C2PA provenance.";
      setTextSafe(
        handoffInfoText,
        `Active-tab screenshot captured from ${String(rec.pageUrl ?? "tab")} (${arr.byteLength} bytes). WARNING: Screenshot only; cannot verify original asset C2PA provenance.`
      );
      decodeDataHandoffBtn.hidden = false;
    }
  } else if (rec.kind === "webpage_image_handoff") {
    const srcUrl = String(rec.srcUrl ?? "");
    if (srcUrl.startsWith("data:image/png;base64,") || srcUrl.startsWith("data:image/jpeg;base64,")) {
      const comma = srcUrl.indexOf(",");
      const b64 = srcUrl.slice(comma + 1);
      const bin = atob(b64);
      const arr = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
      handedOffBlobBytes = arr.buffer;
      lastSourceCaptureCaveat = null;
      setTextSafe(handoffInfoText, `Inline data URL handed off cleanly (${arr.byteLength} bytes). Click below to verify offline.`);
      decodeDataHandoffBtn.hidden = false;
    } else {
      setTextSafe(
        handoffInfoText,
        `Selected image URL (${srcUrl}) NOT fetched automatically (SOURCE_RETRIEVAL_SEPARATE_FROM_OFFLINE_VERIFICATION). Save the original file and drop it below for offline C2PA verification.`
      );
      decodeDataHandoffBtn.hidden = true;
    }
  }
}

void checkExtensionHandoff();

// Expose read-only hook for automated Playwright harness assertions & audit adapter
(window as unknown as {
  __cryptolensClient?: CryptolensWorkerClient;
  __cryptolensBuildAuditReport?: typeof buildUnifiedAuditReportFromWorker;
}).__cryptolensClient = client;
(window as unknown as {
  __cryptolensBuildAuditReport?: typeof buildUnifiedAuditReportFromWorker;
}).__cryptolensBuildAuditReport = buildUnifiedAuditReportFromWorker;
