import type { RuntimeCapabilityRecord } from "./protocol.js";

const SOFTWARE_ADAPTER_MARKERS = [
  "swiftshader",
  "microsoft basic render",
  "llvmpipe",
  "software",
  "warp",
];

export function isSoftwareAdapterInfo(
  vendor: string | null,
  arch: string | null,
  description: string | null,
  isFallbackAdapter: boolean
): boolean {
  if (isFallbackAdapter) return true;
  const v = (vendor ?? "").toLowerCase();
  const a = (arch ?? "").toLowerCase();
  const d = (description ?? "").toLowerCase();
  if (a === "warp" || (v === "microsoft" && (d === "" || d.includes("warp")))) {
    return true;
  }
  const combined = `${v} ${a} ${d}`;
  return SOFTWARE_ADAPTER_MARKERS.some((marker) => combined.includes(marker));
}

export function detectWasmSimdSupport(): boolean {
  try {
    // Valid minimal WASM module containing a v128.const SIMD opcode.
    const simdProbe = new Uint8Array([
      0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0,
      253, 15, 253, 98, 11,
    ]);
    return WebAssembly.validate(simdProbe);
  } catch {
    return false;
  }
}

export async function probeBrowserCapabilities(): Promise<RuntimeCapabilityRecord[]> {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : null;
  const simd = detectWasmSimdSupport();
  const isolated = typeof globalThis.crossOriginIsolated === "boolean" ? globalThis.crossOriginIsolated : false;
  const threading = isolated && typeof SharedArrayBuffer !== "undefined";

  const caps: RuntimeCapabilityRecord[] = [
    {
      schema_version: "cryptolens.runtime_capability.v1",
      backend: simd ? "wasm_simd" : "wasm_cpu",
      requested_provider: simd ? "wasm-simd" : "wasm-cpu",
      actual_provider: simd ? "wasm-simd" : "wasm-cpu",
      outcome: "supported",
      browser_user_agent: ua,
      adapter_vendor: null,
      adapter_architecture: null,
      adapter_description: null,
      is_software_renderer: false,
      hardware_accelerated_verified: false,
      wasm_simd_supported: simd,
      cross_origin_isolated: isolated,
      threading_supported: threading,
      max_buffer_size_bytes: null,
      max_storage_buffer_binding_size_bytes: null,
      failure_reason: isolated
        ? null
        : "crossOriginIsolated=false; using safe single-threaded WASM fallback",
      fallback_from: null,
    },
  ];

  const gpu = (navigator as unknown as { gpu?: GPU }).gpu;
  if (!gpu || typeof gpu.requestAdapter !== "function") {
    caps.push({
      schema_version: "cryptolens.runtime_capability.v1",
      backend: "webgpu",
      requested_provider: "webgpu",
      actual_provider: "none",
      outcome: "unsupported",
      browser_user_agent: ua,
      adapter_vendor: null,
      adapter_architecture: null,
      adapter_description: null,
      is_software_renderer: false,
      hardware_accelerated_verified: false,
      wasm_simd_supported: simd,
      cross_origin_isolated: isolated,
      threading_supported: threading,
      max_buffer_size_bytes: null,
      max_storage_buffer_binding_size_bytes: null,
      failure_reason: "navigator.gpu API unavailable in current browser context",
      fallback_from: null,
    });
    return caps;
  }

  try {
    const adapter = await gpu.requestAdapter({ powerPreference: "high-performance" });
    if (!adapter) {
      caps.push({
        schema_version: "cryptolens.runtime_capability.v1",
        backend: "webgpu",
        requested_provider: "webgpu",
        actual_provider: "none",
        outcome: "unsupported",
        browser_user_agent: ua,
        adapter_vendor: null,
        adapter_architecture: null,
        adapter_description: null,
        is_software_renderer: false,
        hardware_accelerated_verified: false,
        wasm_simd_supported: simd,
        cross_origin_isolated: isolated,
        threading_supported: threading,
        max_buffer_size_bytes: null,
        max_storage_buffer_binding_size_bytes: null,
        failure_reason: "navigator.gpu.requestAdapter() returned null (no WebGPU adapter exposed)",
        fallback_from: null,
      });
      return caps;
    }

    const info = (adapter as unknown as { info?: Record<string, unknown> }).info ?? {};
    const vendor = typeof info.vendor === "string" && info.vendor ? info.vendor : null;
    const arch = typeof info.architecture === "string" && info.architecture ? info.architecture : null;
    const desc = typeof info.description === "string" && info.description ? info.description : null;
    const isFallback = Boolean((adapter as unknown as { isFallbackAdapter?: boolean }).isFallbackAdapter);
    const isSw = isSoftwareAdapterInfo(vendor, arch, desc, isFallback);

    const device = await adapter.requestDevice();
    const maxBuffer = Number(device.limits.maxBufferSize ?? 0) || null;
    const maxStorage = Number(device.limits.maxStorageBufferBindingSize ?? 0) || null;
    device.destroy();

    caps.push({
      schema_version: "cryptolens.runtime_capability.v1",
      backend: "webgpu",
      requested_provider: "webgpu",
      // Still 'supported' only: hardware_accelerated_verified stays false until actual ONNX inference succeeds!
      actual_provider: "webgpu-adapter-probed",
      outcome: "supported",
      browser_user_agent: ua,
      adapter_vendor: vendor,
      adapter_architecture: arch,
      adapter_description: desc,
      is_software_renderer: isSw,
      hardware_accelerated_verified: false,
      wasm_simd_supported: simd,
      cross_origin_isolated: isolated,
      threading_supported: threading,
      max_buffer_size_bytes: maxBuffer,
      max_storage_buffer_binding_size_bytes: maxStorage,
      failure_reason: isSw
        ? "Software/fallback WebGPU adapter detected; must not be reported as hardware GPU acceleration"
        : null,
      fallback_from: null,
    });
  } catch (err) {
    caps.push({
      schema_version: "cryptolens.runtime_capability.v1",
      backend: "webgpu",
      requested_provider: "webgpu",
      actual_provider: "none",
      outcome: "initialization_failure",
      browser_user_agent: ua,
      adapter_vendor: null,
      adapter_architecture: null,
      adapter_description: null,
      is_software_renderer: false,
      hardware_accelerated_verified: false,
      wasm_simd_supported: simd,
      cross_origin_isolated: isolated,
      threading_supported: threading,
      max_buffer_size_bytes: null,
      max_storage_buffer_binding_size_bytes: null,
      failure_reason: `WebGPU device init error: ${err instanceof Error ? err.message : String(err)}`,
      fallback_from: null,
    });
  }

  return caps;
}
