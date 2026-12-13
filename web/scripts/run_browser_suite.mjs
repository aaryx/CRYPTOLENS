import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(scriptsDir, "..");
const repoRoot = path.resolve(webDir, "..");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".onnx": "application/octet-stream",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".mp4": "video/mp4",
};

function findChromeExecutable() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates =
    process.platform === "win32"
      ? [
          "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        ]
      : [
          "/usr/bin/google-chrome",
          "/usr/bin/chromium",
          "/usr/bin/chromium-browser",
        ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

function startStaticServer(coopCoep) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const cleanUrl = (req.url || "/").split("?")[0];
      const relPath = cleanUrl === "/" ? "index.html" : cleanUrl.replace(/^\/+/, "");
      const safeTarget = path.resolve(webDir, relPath);
      if (!safeTarget.startsWith(webDir + path.sep) && safeTarget !== webDir) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      if (!fs.existsSync(safeTarget) || fs.statSync(safeTarget).isDirectory()) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      const ext = path.extname(safeTarget).toLowerCase();
      const headers = {
        "Content-Type": MIME[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
      };
      if (coopCoep) {
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Embedder-Policy"] = "require-corp";
      }
      res.writeHead(200, headers);
      fs.createReadStream(safeTarget).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === "object" && addr ? addr.port : 0 });
    });
  });
}

function makeMinimalValidPngBytes() {
  // 2x2 RGBA solid PNG
  return Uint8Array.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
    0x08, 0x06, 0x00, 0x00, 0x00, 0xaa, 0x69, 0x71, 0xde,
  ]);
}

async function runSuiteOnce({ label, launchArgs, coopCoep, runGpuBench }) {
  const { server, port } = await startStaticServer(coopCoep);
  const origin = `http://127.0.0.1:${port}`;
  const exe = findChromeExecutable();
  const browser = await chromium.launch({
    ...(exe ? { executablePath: exe } : {}),
    headless: !launchArgs.includes("--headed-mode"),
    args: launchArgs.filter((a) => a !== "--headed-mode"),
  });

  const externalRequests = [];
  const consoleErrors = [];
  const pageErrors = [];

  try {
    const context = await browser.newContext();
    const page = await context.newPage();

    await page.route("**/*", async (route) => {
      const url = route.request().url();
      if (url.startsWith(origin) || url.startsWith("data:") || url.startsWith("blob:")) {
        await route.continue();
      } else {
        externalRequests.push(url);
        await route.abort();
      }
    });

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => {
      pageErrors.push(String(err));
    });

    await page.goto(`${origin}/index.html`, { waitUntil: "domcontentloaded" });
    await page.waitForFunction(() => Boolean((window).__cryptolensClient));

    // 1. Capability probe
    const capProbe = await page.evaluate(async () => {
      const client = (window).__cryptolensClient;
      return await client.probeCapabilities();
    });

    // 2. Signed C2PA + Spatial parity in real Chrome Web Worker (when fixture env vars supplied)
    let signedVerifyOut = { skipped: true };
    if (process.env.CRYPTOLENS_SIGNED_PNG && process.env.CRYPTOLENS_CA_PEM && process.env.CRYPTOLENS_SPATIAL_PROOF) {
      const signedB64 = fs.readFileSync(process.env.CRYPTOLENS_SIGNED_PNG).toString("base64");
      const anchorPemTxt = fs.readFileSync(process.env.CRYPTOLENS_CA_PEM, "utf-8");
      const spatialTxt = fs.readFileSync(process.env.CRYPTOLENS_SPATIAL_PROOF, "utf-8");
      signedVerifyOut = await page.evaluate(
        async ({ b64, pem, sp }) => {
          const client = (window).__cryptolensClient;
          const u8 = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          const progressStages = [];
          const res = await client.runVerify(
            {
              profile: "fast",
              assetBytes: u8.buffer,
              fileName: "signed_browser_probe.png",
              extensionHint: "png",
              anchorPem: pem,
              spatialProofJson: sp,
              referenceC2paBytes: null,
              researchProfile: true,
              validationEpoch: 0,
              allowWebGpu: true,
              modelBytes: null,
              expectedModelSha256: null,
            },
            undefined,
            (ev) => progressStages.push(ev.stage)
          );
          return {
            skipped: false,
            progressStages,
            c2pa: res.c2pa,
            spatial: res.spatial,
            reconciliation: res.reconciliation,
            schedulerPlan: res.schedulerPlan,
            stageTimingsMs: res.stageTimingsMs,
            telemetry: res.telemetry,
          };
        },
        { b64: signedB64, pem: anchorPemTxt, sp: spatialTxt }
      );
    }

    // 2b. Signed MP4 video verification & timeline UI interaction
    let videoVerifyOut = { skipped: true };
    const signedMp4Path = process.env.CRYPTOLENS_SIGNED_MP4 || path.join(repoRoot, "experiments", "video-fixtures", "sample_signed_research_160x120.mp4");
    const signedMp4CaPath = process.env.CRYPTOLENS_SIGNED_MP4_CA || path.join(repoRoot, "experiments", "video-fixtures", "sample_signed_video_public_ca.crt");
    if (fs.existsSync(signedMp4Path) && fs.existsSync(signedMp4CaPath)) {
      const mp4B64 = fs.readFileSync(signedMp4Path).toString("base64");
      const mp4PemTxt = fs.readFileSync(signedMp4CaPath, "utf-8");
      await page.fill("#anchorPem", mp4PemTxt);
      await page.setInputFiles("#mediaInput", signedMp4Path);
      await page.click("#runBtn");
      await page.waitForFunction(
        () => document.getElementById("statusLine")?.textContent?.includes("Local verification complete"),
        { timeout: 15000 }
      );
      const chipCount = await page.locator("#timelineContainer button.timeline-chip").count();
      if (chipCount > 0) {
        await page.locator("#timelineContainer button.timeline-chip").first().click();
      }
      const uiStatus = await page.locator("#statusLine").textContent();
      const verdictTxt = await page.locator("#verdictOut").textContent();
      const workerDirect = await page.evaluate(
        async ({ b64, pem }) => {
          const client = (window).__cryptolensClient;
          const u8 = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          return await client.runVerify({
            profile: "balanced",
            assetBytes: u8.buffer,
            fileName: "sample_signed_research_160x120.mp4",
            extensionHint: "mp4",
            anchorPem: pem,
            spatialProofJson: null,
            referenceC2paBytes: null,
            researchProfile: true,
            validationEpoch: 0,
            allowWebGpu: false,
            modelBytes: null,
            expectedModelSha256: null,
          });
        },
        { b64: mp4B64, pem: mp4PemTxt }
      );
      videoVerifyOut = {
        skipped: false,
        uiStatus,
        chipCount,
        uiVerdictParsed: verdictTxt ? JSON.parse(verdictTxt) : null,
        c2paValid: workerDirect.c2pa?.bmff_hard_binding_valid ?? false,
        claimSignatureValid: workerDirect.c2pa?.claim_signature_valid ?? false,
        reconciliationDecision: workerDirect.reconciliation?.selective_decision?.decision ?? null,
        videoSummary: workerDirect.videoSummary ?? null,
        stageTimingsMs: workerDirect.stageTimingsMs,
      };
    }

    // 3. Malformed PNG + XSS payload test
    const minimalBadBytes = Array.from(makeMinimalValidPngBytes());

    const malformedOut = await page.evaluate(async (bytesArr) => {
      const client = (window).__cryptolensClient;
      const u8 = new Uint8Array(bytesArr);
      try {
        await client.runVerify({
          profile: "fast",
          assetBytes: u8.buffer,
          fileName: "<img src=x onerror=window.__xss=1>.png",
          extensionHint: "png",
          anchorPem: "",
          spatialProofJson: null,
          referenceC2paBytes: null,
          researchProfile: true,
          validationEpoch: 0,
          allowWebGpu: false,
          modelBytes: null,
          expectedModelSha256: null,
        });
        return { rejected: false };
      } catch (err) {
        return { rejected: true, message: err instanceof Error ? err.message : String(err), xssTriggered: Boolean((window).__xss) };
      }
    }, minimalBadBytes);

    // Check cancellation + queue bound enforcement
    const cancelTest = await page.evaluate(async () => {
      const client = (window).__cryptolensClient;
      const ac = new AbortController();
      ac.abort();
      try {
        await client.runVerify(
          {
            profile: "fast",
            assetBytes: new Uint8Array([1, 2, 3, 4]).buffer,
            fileName: "cancel.png",
            extensionHint: "png",
            anchorPem: "",
            spatialProofJson: null,
            referenceC2paBytes: null,
            researchProfile: false,
            validationEpoch: 0,
            allowWebGpu: false,
            modelBytes: null,
            expectedModelSha256: null,
          },
          ac.signal
        );
        return { cancelledCorrectly: false };
      } catch (err) {
        return { cancelledCorrectly: String(err).includes("CANCELLED") };
      }
    });

    // Optional real ONNX + TrustMark Q Decoder WebGPU/WASM execution + tampered hash rejection
    const decoderPath = path.join(repoRoot, "models", "trustmark", "decoder_Q.onnx");
    let modelAudit = { skipped: true, reason: "models/trustmark/decoder_Q.onnx absent" };
    if (runGpuBench && fs.existsSync(decoderPath)) {
      const modelBuf = fs.readFileSync(decoderPath);
      const modelB64 = modelBuf.toString("base64");
      const sampleInputPath = process.env.CRYPTOLENS_SIGNED_PNG;
      let deviceLossOut = { skipped: true };
      if (sampleInputPath && fs.existsSync(sampleInputPath)) {
        const imgB64 = fs.readFileSync(sampleInputPath).toString("base64");
        deviceLossOut = await page.evaluate(async ({ mb64, ib64 }) => {
          const client = (window).__cryptolensClient;
          const mBin = Uint8Array.from(atob(mb64), (c) => c.charCodeAt(0));
          const iBin = Uint8Array.from(atob(ib64), (c) => c.charCodeAt(0));
          const res = await client.runVerify({
            profile: "balanced",
            assetBytes: iBin.buffer,
            fileName: "deviceloss_test.png",
            extensionHint: "png",
            anchorPem: "",
            spatialProofJson: null,
            referenceC2paBytes: null,
            researchProfile: true,
            validationEpoch: 0,
            allowWebGpu: true,
            modelBytes: mBin.buffer,
            expectedModelSha256:
              "sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df",
            forceSimulateDeviceLoss: true,
          });
          return {
            skipped: false,
            watermarkResult: res.watermarkResult,
            capabilities: res.capabilities,
            stageTimingsMs: res.stageTimingsMs,
          };
        }, { mb64: modelB64, ib64: imgB64 });
      }
      const tamperCheck = await page.evaluate(async (b64) => {
        const bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        bin[bin.length - 1] ^= 0xff; // Flip last byte
        const client = (window).__cryptolensClient;
        const fakePng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
        try {
          // Run gpu benchmark with tampered hash check
          await client.runGpuBenchmark({
            iterations: 1,
            tensorReuse: false,
            modelBytes: bin.buffer,
            expectedModelSha256:
              "sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df",
          });
          return { rejectedTamperedModel: false };
        } catch (err) {
          return {
            rejectedTamperedModel: String(err).includes("MODEL_HASH_MISMATCH"),
            error: String(err),
          };
        }
      }, modelB64);

      const benchNoReuse = await page.evaluate(async (b64) => {
        const bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        const client = (window).__cryptolensClient;
        return await client.runGpuBenchmark({
          iterations: 5,
          tensorReuse: false,
          modelBytes: bin.buffer,
          expectedModelSha256:
            "sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df",
        });
      }, modelB64);

      const benchReuse = await page.evaluate(async (b64) => {
        const bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        const client = (window).__cryptolensClient;
        return await client.runGpuBenchmark({
          iterations: 5,
          tensorReuse: true,
          modelBytes: bin.buffer,
          expectedModelSha256:
            "sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df",
        });
      }, modelB64);

      modelAudit = {
        skipped: false,
        deviceLossOut,
        tamperCheck,
        benchNoReuse: benchNoReuse.result,
        benchReuse: benchReuse.result,
      };
    }

    return {
      label,
      coopCoep,
      externalRequestsCount: externalRequests.length,
      externalRequests,
      consoleErrors,
      pageErrors,
      capProbe,
      signedVerifyOut,
      videoVerifyOut,
      malformedOut,
      cancelTest,
      modelAudit,
    };
  } finally {
    await browser.close();
    server.close();
  }
}

async function main() {
  const mode = process.argv[2] || "standard";
  const runs = [];
  if (mode === "gpu_probe") {
    runs.push(
      await runSuiteOnce({
        label: "headed_chrome_native_webgpu_rtx3050",
        launchArgs: ["--headed-mode", "--no-sandbox"],
        coopCoep: true,
        runGpuBench: true,
      })
    );
    runs.push(
      await runSuiteOnce({
        label: "headless_swiftshader_control",
        launchArgs: ["--no-sandbox", "--enable-unsafe-webgpu", "--enable-unsafe-swiftshader"],
        coopCoep: true,
        runGpuBench: false,
      })
    );
  } else if (mode === "all") {
    runs.push(
      await runSuiteOnce({
        label: "headless_single_thread_no_coop",
        launchArgs: ["--no-sandbox"],
        coopCoep: false,
        runGpuBench: false,
      })
    );
    runs.push(
      await runSuiteOnce({
        label: "headless_coop_coep_isolated",
        launchArgs: ["--no-sandbox", "--enable-unsafe-webgpu"],
        coopCoep: true,
        runGpuBench: true,
      })
    );
    runs.push(
      await runSuiteOnce({
        label: "chrome_vulkan_webgpu_probe",
        launchArgs: [
          "--no-sandbox",
          "--enable-unsafe-webgpu",
          "--use-angle=vulkan",
          "--enable-features=Vulkan",
          "--ignore-gpu-blocklist",
        ],
        coopCoep: true,
        runGpuBench: true,
      })
    );
  } else {
    runs.push(
      await runSuiteOnce({
        label: "default_ci_safe",
        launchArgs: ["--no-sandbox"],
        coopCoep: true,
        runGpuBench: false,
      })
    );
  }
  console.log(JSON.stringify({ runs }, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
