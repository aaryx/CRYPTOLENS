import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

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

  console.log(JSON.stringify({ ts_security_tests_passed: true, checks: 4 }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
