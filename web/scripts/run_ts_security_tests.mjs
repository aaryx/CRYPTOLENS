import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { buildUnifiedAuditReportFromWorker, renderEscapedAuditHtml } from "../dist/audit_adapter.js";
import { sanitizeHandoffMessage } from "../dist/extension_background.js";
import { isSoftwareAdapterInfo } from "../dist/capabilities.js";
import { verifyPinnedModelBytes } from "../dist/model_registry.js";
import { CryptolensWorkerClient } from "../dist/protocol.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(here, "..");

async function main() {
  // 1. Software / WARP adapter detection invariants (M08-T05, M08-T11)
  assert.equal(isSoftwareAdapterInfo("google", "swiftshader", "Google SwiftShader", false), true);
  assert.equal(isSoftwareAdapterInfo("microsoft", "warp", "", false), true);
  assert.equal(isSoftwareAdapterInfo("microsoft", "d3d12_generic", "", false), true);
  assert.equal(isSoftwareAdapterInfo("nvidia", "ampere", "NVIDIA GeForce RTX 3050 Laptop GPU", true), true);
  assert.equal(isSoftwareAdapterInfo("nvidia", "ampere", "NVIDIA GeForce RTX 3050 Laptop GPU", false), false);

  // 2. Cryptographic model hash gate (M08-T10, M08-T16)
  const payload = new TextEncoder().encode("cryptolens-onnx-model-payload-v1");
  const digestBuf = await crypto.subtle.digest("SHA-256", payload);
  const expectedHex =
    "sha256:" +
    Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  const good = await verifyPinnedModelBytes(payload.buffer, expectedHex);
  assert.equal(good.ok, true);
  assert.equal(good.actualSha256, expectedHex);

  const tampered = payload.slice();
  tampered[0] ^= 0x01;
  const bad = await verifyPinnedModelBytes(tampered.buffer, expectedHex);
  assert.equal(bad.ok, false);

  await assert.rejects(() => verifyPinnedModelBytes(payload.buffer, "sha256:short"), /INVALID_EXPECTED_HASH_FORMAT/);

  // 3. CSP & Zero-CDN static hardening audit on web/index.html + web/dist/*.js (M08-T16, M08-T17)
  const html = fs.readFileSync(path.join(webDir, "index.html"), "utf-8");
  assert.ok(html.includes("object-src 'none'"), "CSP must deny object-src");
  assert.ok(html.includes("default-src 'self'"), "CSP must lock default-src 'self'");
  assert.ok(html.includes("worker-src 'self'"), "CSP must lock worker-src 'self'");
  assert.equal(html.includes("'unsafe-eval'"), false, "CSP must NEVER allow 'unsafe-eval'");
  assert.equal(html.includes("'unsafe-inline'"), false, "CSP must NEVER allow 'unsafe-inline'");

  for (const name of fs.readdirSync(path.join(webDir, "dist"))) {
    if (!name.endsWith(".js")) continue;
    const jsTxt = fs.readFileSync(path.join(webDir, "dist", name), "utf-8");
    assert.equal(/https?:\/\/cdn|unpkg\.com|jsdelivr\.net/i.test(jsTxt), false, `CDN reference found in ${name}`);
    assert.equal(jsTxt.includes("innerHTML"), false, `Dangerous innerHTML usage in ${name}`);
  }

  // 4. Worker client cancellation & queue bound invariants (using minimal mock Worker)
  const origWorker = globalThis.Worker;
  let postedCount = 0;
  class MockWorker {
    constructor() {
      this.onmessage = null;
      this.onerror = null;
      this.terminated = false;
    }
    postMessage() {
      postedCount += 1;
    }
    terminate() {
      this.terminated = true;
    }
  }
  globalThis.Worker = MockWorker;
  try {
    const client = new CryptolensWorkerClient({ workerScriptUrl: "./dist/worker.js", maxQueueSize: 2 });
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      () =>
        Promise.race([
          client.runVerify(
            {
              profile: "fast",
              assetBytes: new Uint8Array([1, 2, 3]).buffer,
              fileName: "a.png",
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
          ),
          new Promise((_, rej) => setTimeout(() => rej(new Error("ABORT_TIMEOUT")), 300)),
        ]),
      /CANCELLED/
    );
    assert.equal(postedCount, 0);

    // Saturate bounded queue (=2) then verify 3rd rejects with QUEUE_FULL
    const p1 = client.probeCapabilities();
    const p2 = client.probeCapabilities();
    assert.equal(client.activeQueueDepth, 2);
    await assert.rejects(() => client.probeCapabilities(), /QUEUE_FULL/);
    client.terminateAndReset();
    await assert.rejects(() => p1, /WORKER_TERMINATED/);
    await assert.rejects(() => p2, /WORKER_TERMINATED/);
  } finally {
    globalThis.Worker = origWorker;
  }

  // 5. MV3 Handoff URL sanitizer & HTML XSS escape tests (M10-T13, M10-T28, M10-T31, M11-T19)
  assert.equal(sanitizeHandoffMessage("javascript:alert(1)", "https://example.org", 1), null);
  assert.equal(sanitizeHandoffMessage("file:///etc/passwd", "https://example.org", 1), null);
  assert.equal(sanitizeHandoffMessage("data:image/svg+xml,<svg onload=alert(1)>", "https://example.org", 1), null);
  assert.equal(sanitizeHandoffMessage("data:text/html;base64,PHNjcmlwdD4=", "https://example.org", 1), null);
  assert.equal(sanitizeHandoffMessage(`https://example.org/${"a".repeat(4100)}`, "https://example.org", 1), null);
  const badTabRec = sanitizeHandoffMessage("https://example.org/img.png", "https://example.org/page", -7);
  assert.ok(badTabRec !== null);
  assert.equal(badTabRec.tabId, null);
  const okHandoff = sanitizeHandoffMessage("https://example.org/img.png", "https://example.org/page", 7);
  assert.ok(okHandoff !== null);
  assert.equal(okHandoff.tabId, 7);
  assert.equal(okHandoff.authorizedNetworkFetch, false);
  const unifiedRep = buildUnifiedAuditReportFromWorker(
    {
      type: "verify_result",
      requestId: "r1",
      ingestion: { asset_id: "sha256:" + "a".repeat(64), format: "png", width: 32, height: 32, byte_len: 100 },
      c2pa: { manifest_present: false, success_codes: [], failure_codes: [], raw_codes: [], observations: [] },
      spatial: null,
      reconciliation: {},
      schedulerPlan: {},
      watermarkResult: null,
      videoSummary: null,
      capabilities: [],
      stageTimingsMs: {},
      telemetry: { crossOriginIsolated: false, threadingMode: "single_threaded_fallback", jsHeapUsedBytes: null, gpuMemoryMeasured: false, gpuMemoryNote: "" },
    },
    { profile: "fast", sourceFileName: "/Users/secret/<img src=x onerror=alert(1)>.png", redacted: true }
  );
  assert.equal(unifiedRep.temporal_forensics.calibrated_video_score, null);
  assert.equal(unifiedRep.spatial_forensics.overlay_calibrated_probabilities, false);
  const escHtml = renderEscapedAuditHtml(unifiedRep);
  assert.equal(escHtml.includes("<img"), false);
  assert.ok(escHtml.includes("&lt;img src=x onerror=alert(1)&gt;.png"));
  assert.equal(escHtml.includes("/Users/secret/"), false);

  console.log(JSON.stringify({ ts_security_tests_passed: true, checks: 5 }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
