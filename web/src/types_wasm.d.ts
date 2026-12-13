export default function init(module_or_path?: unknown): Promise<unknown>;
export function inspect_media_in_wasm(
  asset_bytes: Uint8Array,
  expected_ext: string,
  policy_json: string
): string;
export function verify_c2pa_in_wasm(asset_bytes: Uint8Array, anchor_pem: string): string;
export function verify_c2pa_with_options_in_wasm(
  asset_bytes: Uint8Array,
  expected_ext: string,
  anchor_pem: string,
  policy_json: string,
  research_profile: boolean,
  validation_epoch: number,
  sidecar_bytes: Uint8Array
): string;
export function commit_spatial_in_wasm(
  asset_bytes: Uint8Array,
  expected_ext: string,
  tile_w: number,
  tile_h: number
): string;
export function verify_spatial_in_wasm(
  candidate_bytes: Uint8Array,
  expected_ext: string,
  proof_json: string
): string;
export function verify_c2pa_spatial_in_wasm(
  reference_c2pa_bytes: Uint8Array,
  candidate_bytes: Uint8Array,
  expected_ext: string,
  anchor_pem: string,
  proof_json: string
): string;
export function reconcile_v2_in_wasm(records_json: string, policy_json: string): string;
export function schedule_plan_in_wasm(request_json: string): string;
export function inspect_video_bmff_in_wasm(asset_bytes: Uint8Array): string;
export function extract_mp4_webcodecs_index_in_wasm(asset_bytes: Uint8Array): string;
export function verify_video_c2pa_in_wasm(
  asset_bytes: Uint8Array,
  expected_ext: string,
  anchor_pem: string,
  policy_json: string,
  research_profile: boolean,
  validation_epoch: number,
  sidecar_bytes: Uint8Array
): string;
export function verify_temporal_commitment_in_wasm(
  candidate_frames_json: string,
  bundle_json: string
): string;
