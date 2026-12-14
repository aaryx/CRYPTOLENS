import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(here, "..");
const extDir = path.join(webDir, "extension-dist");

assert.ok(fs.existsSync(extDir), "extension-dist missing; run build:extension first");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf-8"));

assert.equal(manifest.manifest_version, 3);
assert.deepEqual(manifest.permissions.slice().sort(), ["activeTab", "contextMenus", "storage"]);
assert.equal(manifest.host_permissions, undefined, "host_permissions must be absent");
assert.equal(manifest.content_scripts, undefined, "always-on content_scripts must be absent");
assert.equal(manifest.externally_connectable, undefined, "externally_connectable must be absent");

const csp = manifest.content_security_policy?.extension_pages ?? "";
assert.ok(csp.includes("default-src 'self'"));
assert.ok(csp.includes("script-src 'self' 'wasm-unsafe-eval'"));
assert.ok(csp.includes("object-src 'none'"));
assert.ok(csp.includes("connect-src 'self'"));
assert.equal(csp.includes("'unsafe-eval'"), false);
assert.equal(csp.includes("'unsafe-inline'"), false);

const scannedFiles = [];
const walk = (dir) => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else scannedFiles.push(full);
  }
};
walk(extDir);

for (const f of scannedFiles) {
  if (!/\.(html|js|mjs|css|json)$/i.test(f)) continue;
  const txt = fs.readFileSync(f, "utf-8");
  assert.equal(/https?:\/\/(cdn|unpkg|jsdelivr|fonts\.googleapis|fonts\.gstatic)/i.test(txt), false, `Forbidden CDN URL in ${f}`);
  assert.equal(txt.includes("BEGIN PRIVATE KEY"), false, `Private key header inside packaged extension ${f}`);
  if (f.endsWith(".js") && !f.includes(`${path.sep}vendor${path.sep}`)) {
    assert.equal(/\beval\s*\(/.test(txt), false, `Forbidden eval() in authored extension JS ${f}`);
    assert.equal(txt.includes("innerHTML"), false, `Forbidden innerHTML in authored extension JS ${f}`);
  }
}

assert.ok(fs.existsSync(path.join(extDir, "workspace.html")));
assert.ok(fs.existsSync(path.join(extDir, "popup.html")));
assert.ok(fs.existsSync(path.join(extDir, "dist", "extension_background.js")));
assert.ok(fs.existsSync(path.join(extDir, "vendor", "cryptolens-wasm", "cryptolens_wasm_probe_bg.wasm")));

console.log(JSON.stringify({ extension_audit_passed: true, scanned_files: scannedFiles.length }));
