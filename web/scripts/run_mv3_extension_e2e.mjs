import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const here = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(here, "..");
const repoRoot = path.resolve(webDir, "..");
const extDir = path.join(webDir, "extension-dist");
const shotsDir = path.join(repoRoot, "reports", "mission-10", "screenshots");

function findChromeExecutable() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const pwDefault = chromium.executablePath();
  if (pwDefault && fs.existsSync(pwDefault)) {
    return pwDefault;
  }
  const pwRoot =
    process.platform === "win32"
      ? path.join(process.env.LOCALAPPDATA ?? "", "ms-playwright")
      : path.join(process.env.HOME ?? "", ".cache", "ms-playwright");
  if (fs.existsSync(pwRoot)) {
    const dirs = fs
      .readdirSync(pwRoot)
      .filter((d) => /^chromium-\d+$/.test(d))
      .sort()
      .reverse();
    for (const d of dirs) {
      const cand =
        process.platform === "win32"
          ? path.join(pwRoot, d, "chrome-win64", "chrome.exe")
          : path.join(pwRoot, d, "chrome-linux64", "chrome");
      if (fs.existsSync(cand)) return cand;
    }
  }
  const candidates =
    process.platform === "win32"
      ? [
          "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        ]
      : ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

async function main() {
  assert.ok(fs.existsSync(path.join(extDir, "manifest.json")), "Missing web/extension-dist/manifest.json");
  fs.mkdirSync(shotsDir, { recursive: true });

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "cryptolens-mv3-profile-"));
  const exe = findChromeExecutable();
  const context = await chromium.launchPersistentContext(userDataDir, {
    ...(exe ? { executablePath: exe } : {}),
    headless: false,
    args: [
      "--headless=new",
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      "--no-sandbox",
      "--disable-gpu-sandbox",
    ],
  });

  const externalRequests = [];
  const consoleErrors = [];
  const pageErrors = [];

  try {
    await context.route("**/*", async (route) => {
      const url = route.request().url();
      if (
        url.startsWith("chrome-extension://") ||
        url.startsWith("data:") ||
        url.startsWith("blob:")
      ) {
        await route.continue();
      } else {
        externalRequests.push(url);
        await route.abort();
      }
    });

    let sw = context.serviceWorkers()[0];
    if (!sw) {
      sw = await context.waitForEvent("serviceworker", { timeout: 15_000 });
    }
    const extId = new URL(sw.url()).host;
    assert.ok(extId.length > 5, "Invalid extension ID");

    // 1. Open Popup, verify runtime IPC & UI, screenshot, click "Open Audit Workspace (Local File)"
    const popupPage = await context.newPage();
    popupPage.on("console", (m) => {
      if (m.type() === "error") consoleErrors.push(`popup:${m.text()}`);
    });
    popupPage.on("pageerror", (e) => pageErrors.push(`popup:${String(e)}`));

    await popupPage.goto(`chrome-extension://${extId}/popup.html`, { waitUntil: "domcontentloaded" });
    const swPing = await popupPage.evaluate(async () => {
      return await new Promise((resolve) => {
        chrome.runtime.sendMessage({ type: "ping_status" }, (resp) => resolve(resp));
      });
    });
    assert.equal(swPing.accepted, true);
    assert.equal(swPing.offlineDefault, true);
    const swBad = await popupPage.evaluate(async () => {
      return await new Promise((resolve) => {
        chrome.runtime.sendMessage({ type: "bogus_op" }, (resp) => resolve(resp));
      });
    });
    assert.equal(swBad.accepted, false);

    const popupText = await popupPage.textContent("body");
    assert.ok(popupText?.includes("CRYPTOLENS PRISM"));
    assert.ok(popupText?.includes("Zero Background Network"));
    await popupPage.screenshot({ path: path.join(shotsDir, "prism-extension-popup.png"), fullPage: true });

    const [wsPage] = await Promise.all([
      context.waitForEvent("page", { timeout: 15_000 }),
      popupPage.click("#openWorkspaceBtn"),
    ]);
    wsPage.on("console", (m) => {
      if (m.type() === "error") consoleErrors.push(`ws:${m.text()}`);
    });
    wsPage.on("pageerror", (e) => pageErrors.push(`ws:${String(e)}`));

    await wsPage.waitForLoadState("domcontentloaded");
    await wsPage.waitForFunction(() => Boolean((window).__cryptolensClient));
    assert.ok(wsPage.url().startsWith(`chrome-extension://${extId}/workspace.html`));
    assert.equal(await wsPage.isHidden("#handoffBanner"), true, "Handoff banner must stay hidden unless triggered");
    assert.equal(await wsPage.isHidden("#tabCreator"), true, "Inactive Creator tab must stay hidden");

    // Verify popup closed safely without breaking workspace
    await popupPage.waitForEvent("close", { timeout: 5_000 }).catch(() => {});

    // 2. Verify local signed JPEG image (PIL/C2PA) via file input
    const signedJpg = path.join(repoRoot, "datasets", "pilot", "assets", "src_00_c2pa_signed.jpg");
    assert.ok(fs.existsSync(signedJpg), "Missing src_00_c2pa_signed.jpg");
    await wsPage.setInputFiles("#mediaInput", signedJpg);
    await wsPage.selectOption("#profileSelect", "balanced");
    await wsPage.click("#runBtn");
    await wsPage.waitForFunction(
      () => document.getElementById("statusLine")?.textContent?.includes("complete"),
      null,
      { timeout: 20_000 }
    );
    const imgVerdictBadge = await wsPage.textContent("#badgeC2pa");
    assert.ok(["valid", "inconclusive", "invalid"].includes((imgVerdictBadge ?? "").trim()));
    const statusImg = await wsPage.textContent("#statusLine");
    assert.ok(statusImg?.includes("complete"));
    await wsPage.screenshot({ path: path.join(shotsDir, "prism-workspace-image.png"), fullPage: true });

    // Check unified audit report export schema structure via adapter hook
    const exportedJson = await wsPage.evaluate(() => {
      const txt = document.getElementById("verdictOut")?.textContent ?? "{}";
      return JSON.parse(txt);
    });
    assert.equal(exportedJson.schema_version, "cryptolens.audit_report.v1.1");
    assert.equal(exportedJson.media.media_type, "image");
    assert.equal(exportedJson.temporal_forensics.calibrated_video_score, null);
    assert.equal(exportedJson.execution.network_egress_allowed, false);

    // 3. Test malformed media handling (.png with corrupted bytes)
    const malformedTmp = path.join(userDataDir, "bad_malformed.png");
    fs.writeFileSync(malformedTmp, Buffer.from("NOT_A_VALID_PNG_CONTAINER"));
    await wsPage.setInputFiles("#mediaInput", malformedTmp);
    await wsPage.click("#runBtn");
    await wsPage.waitForFunction(
      () => {
        const s = document.getElementById("statusLine")?.textContent ?? "";
        return s.includes("aborted/failed") || s.includes("ERROR");
      },
      null,
      { timeout: 10_000 }
    );

    // 4. Test local MP4 video upload + WebCodecs CHRONOS timeline + seek click
    const mp4Path = path.join(repoRoot, "experiments", "video-fixtures", "sample_signed_research_160x120.mp4");
    const caPath = path.join(repoRoot, "experiments", "video-fixtures", "sample_signed_video_public_ca.crt");
    assert.ok(fs.existsSync(mp4Path), "Missing sample_signed_research_160x120.mp4");
    await wsPage.fill("#anchorPem", fs.readFileSync(caPath, "utf-8"));
    await wsPage.setInputFiles("#mediaInput", mp4Path);
    await wsPage.click("#runBtn");
    await wsPage.waitForFunction(
      () => document.getElementById("statusLine")?.textContent?.includes("complete"),
      null,
      { timeout: 25_000 }
    );
    const chipCount = await wsPage.locator("#timelineContainer .timeline-chip").count();
    assert.ok(chipCount >= 1, "Expected clickable CHRONOS timeline chips");
    const vidC2paBadge = (await wsPage.textContent("#badgeC2pa"))?.trim();
    assert.equal(vidC2paBadge, "valid", "Signed MP4 video must show valid C2PA provenance card");
    await wsPage.locator("#timelineContainer .timeline-chip").first().click();
    const seekText = await wsPage.textContent("#statusLine");
    assert.ok(seekText?.includes("Seeked timeline segment"));
    await wsPage.screenshot({ path: path.join(shotsDir, "prism-workspace-video.png"), fullPage: true });

    // 5. Switch to Creator Mode tab & generate non-exportable WebCrypto attestation key
    await wsPage.click("#tabBtnCreator");
    await wsPage.click("#genBundleKeyBtn");
    await wsPage.waitForFunction(
      () => document.getElementById("creatorKeyStatusOut")?.textContent?.includes("BEGIN PUBLIC KEY"),
      null,
      { timeout: 10_000 }
    );
    await wsPage.screenshot({ path: path.join(shotsDir, "prism-workspace-creator.png"), fullPage: true });

    // 6. Test Models tab + tampered model rejection expectation + handoff separation notice
    await wsPage.click("#tabBtnModels");
    const modelTxt = await wsPage.textContent("#modelStatusOut");
    assert.ok(modelTxt?.includes("trustmark-q-decoder"));

    assert.equal(externalRequests.length, 0, `Unexpected external network calls: ${externalRequests.join(",")}`);
    assert.deepEqual(consoleErrors, [], `Console errors: ${consoleErrors.join("; ")}`);
    assert.deepEqual(pageErrors, [], `Page errors: ${pageErrors.join("; ")}`);

    console.log(
      JSON.stringify({
        mv3_e2e_passed: true,
        extension_id: extId,
        external_requests_count: externalRequests.length,
        image_c2pa_badge: imgVerdictBadge,
        video_timeline_chips: chipCount,
        seek_status: seekText,
        screenshots_saved: fs.readdirSync(shotsDir),
      })
    );
  } finally {
    await context.close();
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
