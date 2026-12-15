import type {
  ExecutionProfile,
  RuntimeCapabilityRecord,
  WorkerVerifyResultEvent,
} from "./protocol.js";

export type DetectorExecutionStatusTs =
  | "not_requested"
  | "not_executed"
  | "unsupported"
  | "resource_limited"
  | "model_unavailable"
  | "execution_failed"
  | "executed_no_detection"
  | "executed_detected"
  | "inconclusive"
  | "authenticated_mismatch";

export interface UnifiedAuditReportTs {
  schema_version: "cryptolens.audit_report.v1.1";
  report_id: string;
  generated_at: string;
  redacted: boolean;
  engine: {
    product_version: string;
    c2pa_sdk_version: string;
    policy_version: string;
    runtime_versions: Record<string, string>;
    model_versions: Array<{
      model_id: string;
      version: string;
      sha256: string | null;
      license: string | null;
      available: boolean;
    }>;
  };
  media: {
    asset_id: string;
    media_type: "image" | "video" | "unsupported";
    format: string;
    file_size_bytes: number;
    dimensions: { width: number; height: number } | null;
    duration_secs: number | null;
    source_label: string;
    container_metadata: Record<string, unknown> | null;
  };
  execution: {
    profile: ExecutionProfile;
    mode: "offline_strict";
    network_egress_allowed: false;
    actual_backend: string;
    cancelled: boolean;
    resource_limits: Record<string, unknown>;
    incomplete_or_unsupported: string[];
    capability_records: RuntimeCapabilityRecord[];
  };
  cryptographic_provenance: {
    status: "valid" | "invalid" | "missing" | "unsupported" | "inconclusive" | "failed";
    is_cryptographic_proof: boolean;
    manifest_present: boolean;
    claim_signature_valid: boolean;
    trust_state:
      | "trusted_revocation_checked"
      | "trusted_offline_unchecked"
      | "untrusted_signer"
      | "revoked_signer"
      | "expired_without_tsa"
      | "not_applicable";
    content_binding_status: "intact" | "broken" | "no_hard_binding" | "not_applicable";
    actions: string[];
    ingredient_count: number;
    failed_ingredient_count: number;
    validation_codes: string[];
    trust_policy_id: string;
  };
  proactive_watermarks: {
    status: DetectorExecutionStatusTs;
    executed: boolean;
    advisory_only: true;
    recovered_locator: string | null;
    bound_to_signed_manifest: boolean;
    backend: string | null;
    bit_error_rate: number | null;
    notes: string[];
  };
  spatial_forensics: {
    status: DetectorExecutionStatusTs;
    executed: boolean;
    cryptographic_tile_status: string;
    localization_backend: string | null;
    mismatched_tile_count: number | null;
    total_tile_count: number | null;
    mismatched_coords: Array<[number, number]>;
    has_heatmap_overlay: boolean;
    overlay_calibrated_probabilities: false;
    notes: string[];
  };
  temporal_forensics: {
    status: DetectorExecutionStatusTs;
    executed: boolean;
    temporal_commitment_status: string | null;
    sampling_strategy: string | null;
    sampled_frames: number;
    frame_coverage_ratio: number | null;
    temporal_span_coverage_ratio: number | null;
    unexamined_intervals: Array<Record<string, unknown>>;
    candidate_segments: Array<Record<string, unknown>>;
    calibrated_video_score: null;
    benign_confounders: string[];
    notes: string[];
  };
  warning_tiers: {
    raw_observations: string[];
    benign_explanations: string[];
    conflicting_evidence: Array<Record<string, unknown>>;
    review_worthy_findings: string[];
    verified_cryptographic_failures: string[];
  };
  summary: {
    verdict_class:
      | "cryptographic_provenance_verified"
      | "cryptographic_integrity_failure"
      | "no_cryptographic_provenance"
      | "untrusted_signer"
      | "review_recommended_heuristic"
      | "inconclusive_or_abstained"
      | "unsupported_or_resource_limited";
    primary_explanation: string;
    requires_human_review: boolean;
    epistemic_disclosures: string[];
    explicit_limitations: string[];
  };
  raw_observations: Array<Record<string, unknown>>;
}

export function sanitizeBasename(name: string): string {
  const parts = name.split(/[/\\]/);
  const last = parts[parts.length - 1] ?? "media";
  return last.trim() || "media";
}

export function escapeHtmlText(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#x27;");
}

function mapTrustStateTs(
  rawTrust: string | undefined
): UnifiedAuditReportTs["cryptographic_provenance"]["trust_state"] {
  switch (rawTrust) {
    case "TRUSTED_VERIFIED":
    case "TrustedVerified":
      return "trusted_revocation_checked";
    case "TRUSTED_OFFLINE_UNCHECKED":
    case "TrustedOfflineUnchecked":
      return "trusted_offline_unchecked";
    case "UNTRUSTED_SIGNER":
    case "Untrusted":
    case "SelfAsserted":
    case "Unknown":
      return "untrusted_signer";
    case "REVOKED_SIGNER":
    case "Revoked":
      return "revoked_signer";
    case "EXPIRED_WITHOUT_TSA":
    case "Expired":
      return "expired_without_tsa";
    default:
      return "not_applicable";
  }
}

/** Convert worker verification event into schema-validated `cryptolens.audit_report.v1` JSON. */
export function buildUnifiedAuditReportFromWorker(
  res: WorkerVerifyResultEvent,
  opts: {
    profile: ExecutionProfile;
    sourceFileName: string;
    redacted: boolean;
    sourceCaptureCaveat?: string | null;
  }
): UnifiedAuditReportTs {
  const assetIdRaw = String(res.ingestion.asset_id ?? "sha256:" + "0".repeat(64));
  const assetId = /^sha256:[0-9a-f]{64}$/.test(assetIdRaw)
    ? assetIdRaw
    : "sha256:" + "0".repeat(64);
  const shortHex = assetId.slice(7, 19);
  const isVideo = Boolean(res.videoSummary);
  const c2paObj = (isVideo &&
  res.c2pa &&
  typeof res.c2pa.c2pa === "object" &&
  res.c2pa.c2pa !== null
    ? res.c2pa.c2pa
    : res.c2pa) as Record<string, unknown>;
  const rawFormat = isVideo ? "mp4" : String(res.ingestion.format ?? "png").toLowerCase();
  const format = rawFormat === "jpg" ? "jpeg" : rawFormat;
  const byteLen = Number(res.ingestion.byte_len ?? res.videoSummary?.metadata?.byte_len ?? 0);
  const wVal = isVideo ? res.videoSummary?.metadata?.width : res.ingestion.width;
  const hVal = isVideo ? res.videoSummary?.metadata?.height : res.ingestion.height;
  const dimensions =
    typeof wVal === "number" && typeof hVal === "number" && wVal > 0 && hVal > 0
      ? { width: Math.trunc(wVal), height: Math.trunc(hVal) }
      : null;
  const durVal = isVideo ? res.videoSummary?.metadata?.duration_secs : null;
  const durationSecs = typeof durVal === "number" && durVal >= 0 ? durVal : null;

  const successCodes = Array.isArray(c2paObj.success_codes)
    ? (c2paObj.success_codes as string[])
    : [];
  const failureCodes = Array.isArray(c2paObj.failure_codes)
    ? (c2paObj.failure_codes as string[])
    : [];
  const rawCodes = Array.isArray(c2paObj.raw_codes) ? (c2paObj.raw_codes as string[]) : [];
  const manifestPresent = Boolean(c2paObj.manifest_present);
  const sigValid = isVideo
    ? Boolean(res.c2pa.claim_signature_valid)
    : manifestPresent &&
      successCodes.includes("claimSignature.validated") &&
      !failureCodes.some((c) => c.startsWith("claimSignature."));
  const hardMatch = isVideo
    ? Boolean(res.c2pa.bmff_hard_binding_valid)
    : manifestPresent &&
      (successCodes.includes("assertion.dataHash.match") ||
        successCodes.includes("assertion.bmffHash.match") ||
        successCodes.includes("assertion.boxesHash.match")) &&
      !failureCodes.some((c) => c.includes("Hash.mismatch") || c === "claim.hardBindings.missing");

  const axes = (c2paObj.report as Record<string, unknown> | undefined)?.axes as
    | Record<string, string>
    | undefined;
  const trustState = mapTrustStateTs(axes?.signer_trust);

  let c2paStatus: UnifiedAuditReportTs["cryptographic_provenance"]["status"] = "missing";
  if (manifestPresent) {
    if (!sigValid || !hardMatch) {
      c2paStatus = "invalid";
    } else if (
      trustState === "trusted_revocation_checked" ||
      trustState === "trusted_offline_unchecked"
    ) {
      c2paStatus = "valid";
    } else {
      c2paStatus = "inconclusive";
    }
  }

  const spMap = (res.spatial && typeof res.spatial.spatial_map === "object" && res.spatial.spatial_map !== null
    ? res.spatial.spatial_map
    : res.spatial) as Record<string, unknown> | null;
  const mismatchCoords = Array.isArray(spMap?.mismatched_coords)
    ? (spMap?.mismatched_coords as Array<[number, number]>)
    : [];
  const mismatchedCount =
    typeof spMap?.mismatching_tile_count === "number"
      ? spMap.mismatching_tile_count
      : mismatchCoords.length > 0
        ? mismatchCoords.length
        : null;
  const totalTiles = typeof spMap?.total_tiles === "number" ? spMap.total_tiles : null;

  const spatialExecuted = !isVideo && Boolean(spMap);
  const spatialStatus: DetectorExecutionStatusTs = isVideo
    ? "unsupported"
    : !spMap
      ? "not_requested"
      : mismatchedCount && mismatchedCount > 0
        ? "authenticated_mismatch"
        : "executed_no_detection";

  const wm = res.watermarkResult as Record<string, unknown> | null;
  const wmExecuted = Boolean(wm && wm.status !== "NOT_EXECUTED");
  const wmStatus: DetectorExecutionStatusTs =
    wm && wm.status === "VERIFIED_WATERMARK"
      ? "executed_detected"
      : wm && wm.status === "FAILED"
        ? "inconclusive"
        : wmExecuted
          ? "executed_no_detection"
          : "not_executed";

  const candidateSegs = res.videoSummary?.candidates.filter((s) => s.kind === "CANDIDATE") ?? [];
  const unsampledSegs =
    res.videoSummary?.candidates.filter((s) => s.kind === "UNKNOWN_UNSAMPLED") ?? [];
  const totalSamples = res.videoSummary?.demuxIndexSummary?.total_samples ?? 0;
  const decodedCount = res.videoSummary?.decodedFramesCount ?? 0;
  const frameCov = totalSamples > 0 ? Math.min(1, decodedCount / totalSamples) : null;

  const temporalExecuted = isVideo && decodedCount > 0;
  const temporalStatus: DetectorExecutionStatusTs = !isVideo
    ? "unsupported"
    : decodedCount === 0
      ? "not_executed"
      : candidateSegs.length > 0
        ? "executed_detected"
        : "executed_no_detection";

  const cryptoFailures: string[] = [];
  if (manifestPresent && (!sigValid || !hardMatch)) {
    cryptoFailures.push("C2PA claim signature or hard content binding failed.");
  }
  if (mismatchCoords.length > 0) {
    cryptoFailures.push(`Spatial Merkle verification localized ${mismatchCoords.length} altered tiles.`);
  }

  const benignExplanations: string[] = [];
  if (!manifestPresent) {
    benignExplanations.push(
      "No C2PA Content Credentials detected; standard web uploads, camera saves, and screenshots commonly omit manifests."
    );
  }
  if (candidateSegs.length > 0) {
    benignExplanations.push(
      "Video transition/residual flags can arise from benign scene cuts, static holds, fade effects, or transcoding."
    );
  }

  const reviewWorthy: string[] = [];
  if (candidateSegs.length > 0) {
    reviewWorthy.push(
      `Browser WebCodecs temporal pass flagged ${candidateSegs.length} candidate segment(s) requiring human visual review.`
    );
  }

  let verdictClass: UnifiedAuditReportTs["summary"]["verdict_class"] = "no_cryptographic_provenance";
  let primaryExplanation = "No C2PA cryptographic provenance found; asset integrity unattested cryptographically.";
  let requiresReview = false;

  if (cryptoFailures.length > 0) {
    verdictClass = "cryptographic_integrity_failure";
    primaryExplanation = "Cryptographic C2PA hard binding, signature, or authenticated spatial check failed.";
    requiresReview = true;
  } else if (c2paStatus === "valid") {
    verdictClass = "cryptographic_provenance_verified";
    primaryExplanation =
      "C2PA signature and content hash verified locally offline against supplied trust anchor.";
    requiresReview = candidateSegs.length > 0;
  } else if (
    trustState === "untrusted_signer" ||
    trustState === "revoked_signer" ||
    trustState === "expired_without_tsa"
  ) {
    verdictClass = "untrusted_signer";
    primaryExplanation = "C2PA mathematical signature verified, but certificate chain is not policy-trusted.";
    requiresReview = true;
  } else if (reviewWorthy.length > 0) {
    verdictClass = "review_recommended_heuristic";
    primaryExplanation =
      "No cryptographic provenance; bounded heuristic temporal screening flagged intervals for human review.";
    requiresReview = true;
  }

  const limitations = [
    "Browser execution runs strictly offline (zero remote OCSP/CRL or external manifest fetches).",
  ];
  if (opts.sourceCaptureCaveat) {
    limitations.unshift(opts.sourceCaptureCaveat);
  }
  if (isVideo && unsampledSegs.length > 0) {
    limitations.push("Unexamined video intervals are explicitly marked UNKNOWN_UNSAMPLED and never assumed intact.");
  }

  const activeCap =
    res.capabilities.find((c) => c.outcome === "successful_execution") ?? res.capabilities[0];

  return {
    schema_version: "cryptolens.audit_report.v1.1",
    report_id: `report-${shortHex}`,
    generated_at: new Date().toISOString(),
    redacted: opts.redacted,
    engine: {
      product_version: "0.3.0-preview",
      c2pa_sdk_version: "0.92.5",
      policy_version: "1.0.0",
      runtime_versions: {
        browser_wasm: "0.3.0-preview",
      },
      model_versions: wm
        ? [
            {
              model_id: "trustmark-q-decoder",
              version: "1.0.0",
              sha256: typeof wm.model_sha256 === "string" ? wm.model_sha256 : null,
              license: "MIT",
              available: true,
            },
          ]
        : [],
    },
    media: {
      asset_id: assetId,
      media_type: isVideo ? "video" : "image",
      format,
      file_size_bytes: byteLen,
      dimensions,
      duration_secs: durationSecs,
      source_label: opts.redacted ? sanitizeBasename(opts.sourceFileName) : opts.sourceFileName,
      container_metadata: isVideo ? (res.videoSummary?.metadata ?? null) : null,
    },
    execution: {
      profile: opts.profile,
      mode: "offline_strict",
      network_egress_allowed: false,
      actual_backend: activeCap?.actual_provider ?? "wasm_cpu",
      cancelled: false,
      resource_limits: { max_file_bytes: 67108864, max_decoded_pixels: 24000000 },
      incomplete_or_unsupported: unsampledSegs.length > 0 ? ["UNKNOWN_UNSAMPLED video intervals remain uninspected"] : [],
      capability_records: res.capabilities,
    },
    cryptographic_provenance: {
      status: c2paStatus,
      is_cryptographic_proof: c2paStatus === "valid",
      manifest_present: manifestPresent,
      claim_signature_valid: sigValid,
      trust_state: trustState,
      content_binding_status: !manifestPresent
        ? "not_applicable"
        : hardMatch
          ? "intact"
          : "broken",
      actions: isVideo && Array.isArray(res.c2pa.claimed_actions)
        ? (res.c2pa.claimed_actions as string[])
        : [],
      ingredient_count: isVideo ? Number(res.c2pa.ingredient_count ?? 0) : 0,
      failed_ingredient_count: 0,
      validation_codes: rawCodes,
      trust_policy_id: "1.0.0",
    },
    proactive_watermarks: {
      status: wmStatus,
      executed: wmExecuted,
      advisory_only: true,
      recovered_locator: typeof wm?.locator_hex === "string" ? wm.locator_hex : null,
      bound_to_signed_manifest: false,
      backend: wm ? String(wm.backend ?? "onnxruntime-web") : null,
      bit_error_rate: null,
      notes: wm
        ? ["Recovered watermark payload requires matching signed C2PA soft-binding assertion for provenance attribution."]
        : ["No optional TrustMark decoder model executed in this run."],
    },
    spatial_forensics: {
      status: spatialStatus,
      executed: spatialExecuted,
      cryptographic_tile_status: isVideo
        ? "NOT_APPLICABLE_VIDEO_CONTAINER"
        : spMap
          ? mismatchCoords.length > 0
            ? "SPATIAL_VIOLATION_LOCALIZED"
            : "ALL_TILES_INTACT"
          : "NOT_AVAILABLE",
      localization_backend: spMap ? "cryptolens_spatial_wasm" : null,
      mismatched_tile_count: mismatchedCount,
      total_tile_count: totalTiles,
      mismatched_coords: mismatchCoords,
      has_heatmap_overlay: Boolean(spMap),
      overlay_calibrated_probabilities: false,
      notes: spMap
        ? ["Tile matches reflect exact cryptographic grid hashes, not semantic/factual truth."]
        : ["No reference spatial proof supplied."],
    },
    temporal_forensics: {
      status: temporalStatus,
      executed: temporalExecuted,
      temporal_commitment_status: null,
      sampling_strategy: isVideo ? "browser_webcodecs_keyframe_prefix" : null,
      sampled_frames: decodedCount,
      frame_coverage_ratio: frameCov,
      temporal_span_coverage_ratio: frameCov,
      unexamined_intervals: unsampledSegs as unknown as Array<Record<string, unknown>>,
      candidate_segments: candidateSegs as unknown as Array<Record<string, unknown>>,
      calibrated_video_score: null,
      benign_confounders: isVideo
        ? ["Static camera holds, exposure fades, and H.264 transcodes can trigger residual indicators."]
        : [],
      notes: isVideo ? [res.videoSummary?.telemetryNote ?? "Bounded WebCodecs decode"] : [],
    },
    warning_tiers: {
      raw_observations: rawCodes,
      benign_explanations: benignExplanations,
      conflicting_evidence: [],
      review_worthy_findings: reviewWorthy,
      verified_cryptographic_failures: cryptoFailures,
    },
    summary: {
      verdict_class: verdictClass,
      primary_explanation: primaryExplanation,
      requires_human_review: requiresReview,
      epistemic_disclosures: [
        "Valid cryptographic provenance verifies key possession over signed bytes, never factual truthfulness (Rule 6).",
        "Missing provenance or watermarks is NOT evidence of manipulation (Rule 7).",
        "Forensic overlays and temporal residuals are heuristic cues with benign confounders, never cryptographic proof (Rule 8).",
      ],
      explicit_limitations: limitations,
    },
    raw_observations: Array.isArray(c2paObj.observations)
      ? (c2paObj.observations as Array<Record<string, unknown>>)
      : [],
  };
}

export function renderEscapedAuditHtml(report: UnifiedAuditReportTs): string {
  const rows: Array<[string, string]> = [
    ["Report ID", report.report_id],
    ["Asset SHA-256", report.media.asset_id],
    ["Source Label", report.media.source_label],
    ["Media / Format", `${report.media.media_type} / ${report.media.format}`],
    ["Profile / Backend", `${report.execution.profile} / ${report.execution.actual_backend}`],
    ["Verdict Class", report.summary.verdict_class],
    ["Primary Explanation", report.summary.primary_explanation],
    [
      "C2PA Provenance",
      `status=${report.cryptographic_provenance.status}, trust=${report.cryptographic_provenance.trust_state}, binding=${report.cryptographic_provenance.content_binding_status}`,
    ],
    [
      "Spatial Forensics",
      `status=${report.spatial_forensics.status}, tile_status=${report.spatial_forensics.cryptographic_tile_status}`,
    ],
    [
      "Temporal Forensics",
      `status=${report.temporal_forensics.status}, sampled_frames=${report.temporal_forensics.sampled_frames}, calibrated_video_score=null`,
    ],
  ];
  const tr = rows
    .map(([k, v]) => `<tr><th>${escapeHtmlText(k)}</th><td>${escapeHtmlText(v)}</td></tr>`)
    .join("\n");
  const lim = report.summary.epistemic_disclosures
    .concat(report.summary.explicit_limitations)
    .map((s) => `<li>${escapeHtmlText(s)}</li>`)
    .join("\n");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>CRYPTOLENS PRISM Audit Report</title>
<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#0f172a;background:#f8fafc}table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #cbd5e1}th,td{padding:.55rem .75rem;border-bottom:1px solid #e2e8f0;text-align:left}th{width:220px;background:#f1f5f9}</style>
</head>
<body>
<h1>CRYPTOLENS PRISM Offline Verification Report</h1>
<table><tbody>${tr}</tbody></table>
<h2>Epistemic Disclosures &amp; Limitations</h2>
<ul>${lim}</ul>
</body>
</html>`;
}
