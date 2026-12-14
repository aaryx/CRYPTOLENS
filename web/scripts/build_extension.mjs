import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(here, "..");
const extSrcDir = path.join(webDir, "extension");
const extOutDir = path.join(webDir, "extension-dist");

function copyRecursive(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const sPath = path.join(src, entry.name);
    const dPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyRecursive(sPath, dPath);
    } else {
      fs.copyFileSync(sPath, dPath);
    }
  }
}

fs.rmSync(extOutDir, { recursive: true, force: true });
fs.mkdirSync(extOutDir, { recursive: true });

// 1. Copy manifest.json, popup.html, and icons/
copyRecursive(extSrcDir, extOutDir);

// 2. Copy shared workspace UI & styles cleanly as workspace.html (zero duplicated UI code)
fs.copyFileSync(path.join(webDir, "index.html"), path.join(extOutDir, "workspace.html"));
fs.copyFileSync(path.join(webDir, "styles.css"), path.join(extOutDir, "styles.css"));

// 3. Copy compiled dist/*.js and vendor/{cryptolens-wasm,ort}/* (strictly packaged locally, zero CDNs)
copyRecursive(path.join(webDir, "dist"), path.join(extOutDir, "dist"));
copyRecursive(path.join(webDir, "vendor"), path.join(extOutDir, "vendor"));

// Strip unused Node/test-only files if any ended up inside dist/vendor
for (const d of [extOutDir]) {
  const mapFiles = [];
  const walk = (p) => {
    for (const e of fs.readdirSync(p, { withFileTypes: true })) {
      const fp = path.join(p, e.name);
      if (e.isDirectory()) walk(fp);
      else if (e.name.endsWith(".map") || e.name.endsWith(".d.ts")) mapFiles.push(fp);
    }
  };
  walk(d);
  for (const mf of mapFiles) fs.rmSync(mf, { force: true });
}

console.log(JSON.stringify({ built_extension_dir: extOutDir, status: "ok" }));
