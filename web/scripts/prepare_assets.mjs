import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(scriptsDir, "..");
const repoRoot = path.resolve(webDir, "..");
const vendorDir = path.join(webDir, "vendor");
const ortDest = path.join(vendorDir, "ort");
const wasmDest = path.join(vendorDir, "cryptolens-wasm");

fs.rmSync(ortDest, { recursive: true, force: true });
fs.rmSync(wasmDest, { recursive: true, force: true });
fs.mkdirSync(ortDest, { recursive: true });
fs.mkdirSync(wasmDest, { recursive: true });

const REQUIRED_ORT_ASSETS = new Set([
  "ort.webgpu.min.mjs",
  "ort-wasm-simd-threaded.jsep.mjs",
  "ort-wasm-simd-threaded.jsep.wasm",
  "ort-wasm-simd-threaded.mjs",
  "ort-wasm-simd-threaded.wasm",
]);

const ortSrc = path.join(webDir, "node_modules", "onnxruntime-web", "dist");
if (fs.existsSync(ortSrc)) {
  for (const name of fs.readdirSync(ortSrc)) {
    if (REQUIRED_ORT_ASSETS.has(name)) {
      fs.copyFileSync(path.join(ortSrc, name), path.join(ortDest, name));
    }
  }
}

const wasmPkg = path.join(repoRoot, "experiments", "wasm-c2pa-probe", "pkg");
if (fs.existsSync(wasmPkg)) {
  for (const name of fs.readdirSync(wasmPkg)) {
    if (name.endsWith(".js") || name.endsWith(".wasm") || name.endsWith(".d.ts")) {
      fs.copyFileSync(path.join(wasmPkg, name), path.join(wasmDest, name));
    }
  }
}

console.log(
  JSON.stringify({
    ortFiles: fs.readdirSync(ortDest).length,
    wasmFiles: fs.readdirSync(wasmDest).length,
  })
);
