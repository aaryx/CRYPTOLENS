import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(scriptsDir, "..");
const repoRoot = path.resolve(webDir, "..");
const vendorDir = path.join(webDir, "vendor");
const ortDest = path.join(vendorDir, "ort");
const wasmDest = path.join(vendorDir, "cryptolens-wasm");

fs.mkdirSync(ortDest, { recursive: true });
fs.mkdirSync(wasmDest, { recursive: true });

const ortSrc = path.join(webDir, "node_modules", "onnxruntime-web", "dist");
if (fs.existsSync(ortSrc)) {
  for (const name of fs.readdirSync(ortSrc)) {
    if (
      name.startsWith("ort.webgpu") ||
      name.startsWith("ort.wasm") ||
      name.startsWith("ort.min") ||
      name.startsWith("ort-wasm")
    ) {
      if (name.endsWith(".mjs") || name.endsWith(".js") || name.endsWith(".wasm")) {
        fs.copyFileSync(path.join(ortSrc, name), path.join(ortDest, name));
      }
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
