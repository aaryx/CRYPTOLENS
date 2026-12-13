export const env: {
  wasm: {
    wasmPaths: string;
    numThreads: number;
    simd: boolean;
  };
  webgpu: {
    powerPreference?: string;
  };
};
export class Tensor {
  readonly type: string;
  readonly data: Float32Array | Int32Array | Uint8Array;
  readonly dims: readonly number[];
  constructor(type: string, data: Float32Array | Int32Array | Uint8Array, dims: readonly number[]);
  getData(): Promise<Float32Array | Int32Array | Uint8Array>;
  dispose(): void;
}
export interface InferenceSession {
  readonly inputNames: readonly string[];
  readonly outputNames: readonly string[];
  run(feeds: Record<string, Tensor>): Promise<Record<string, Tensor>>;
  release(): Promise<void>;
}
export const InferenceSession: {
  create(
    modelBuffer: Uint8Array,
    options?: {
      executionProviders?: string[];
      graphOptimizationLevel?: "disabled" | "basic" | "extended" | "all";
    }
  ): Promise<InferenceSession>;
};
