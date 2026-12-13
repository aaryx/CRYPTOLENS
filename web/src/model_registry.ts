export interface PinnedModelEntry {
  modelId: string;
  version: string;
  license: string;
  sha256: string; // "sha256:<64 hex>"
  provenance: string;
  supportedProviders: ("webgpu" | "wasm")[];
  researchOnly: boolean;
  limitations: string;
}

export const BROWSER_MODEL_REGISTRY: Record<string, PinnedModelEntry> = {
  "trustmark-q-decoder": {
    modelId: "trustmark-q-decoder",
    version: "1.0.0",
    license: "MIT",
    sha256: "sha256:ee3268f057c9dabef680e169302f5973d0589feea86189ed229a896cc3aa88df",
    provenance: "https://github.com/adobe/trustmark (commit 4c60b9fdb4125fca3001f0803e6890a6b55371ac)",
    supportedProviders: ["webgpu", "wasm"],
    researchOnly: false,
    limitations: "Fixed 256x256 input; crop >=50% drops recovery; requires trusted signed payload binding.",
  },
};

export async function sha256PrefixedBytes(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return `sha256:${hex}`;
}

export async function verifyPinnedModelBytes(
  modelBytes: ArrayBuffer,
  expectedSha256: string
): Promise<{ ok: boolean; actualSha256: string }> {
  const normalizedExpected = expectedSha256.trim().toLowerCase();
  if (!/^sha256:[0-9a-f]{64}$/.test(normalizedExpected)) {
    throw new Error(`INVALID_EXPECTED_HASH_FORMAT: ${expectedSha256}`);
  }
  const actualSha256 = await sha256PrefixedBytes(modelBytes);
  return {
    ok: actualSha256 === normalizedExpected,
    actualSha256,
  };
}
