use crate::capabilities::{
    RuntimeVersionInfo, EVIDENCE_BUNDLE_SCHEMA_VERSION, LEGACY_AUDIT_SCHEMA_VERSION_V1,
    PUBLIC_AUDIT_SCHEMA_VERSION,
};
use crate::error::EngineError;
use crate::models::ModelVersionRef;
use chrono::Utc;
use cryptolens_types::{
    canonical_json_string, sha256_prefixed, EvidenceRecord, ExecutionMode, RuntimeCapabilityRecord,
};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey, LineEnding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

pub const BUNDLE_MAX_MANIFEST_BYTES: usize = 1_048_576;
pub const BUNDLE_MAX_ARTIFACTS: usize = 64;
pub const BUNDLE_MAX_SINGLE_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
pub const BUNDLE_MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactMode {
    ShareableDefault,
    FullLocal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDimensions {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaSection {
    pub asset_id: String,
    pub media_type: String,
    pub format: String,
    pub file_size_bytes: usize,
    pub dimensions: Option<MediaDimensions>,
    pub duration_secs: Option<f64>,
    pub source_label: String,
    pub container_metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionSection {
    pub profile: String,
    pub mode: String,
    pub network_egress_allowed: bool,
    pub actual_backend: String,
    pub cancelled: bool,
    pub resource_limits: serde_json::Value,
    pub incomplete_or_unsupported: Vec<String>,
    pub capability_records: Vec<RuntimeCapabilityRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptographicProvenanceCard {
    pub status: String,
    pub is_cryptographic_proof: bool,
    pub manifest_present: bool,
    pub claim_signature_valid: bool,
    pub trust_state: String,
    pub content_binding_status: String,
    pub actions: Vec<String>,
    pub ingredient_count: usize,
    pub failed_ingredient_count: usize,
    pub validation_codes: Vec<String>,
    pub trust_policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProactiveWatermarkCard {
    pub status: String,
    #[serde(default)]
    pub executed: bool,
    pub advisory_only: bool,
    pub recovered_locator: Option<String>,
    pub bound_to_signed_manifest: bool,
    pub backend: Option<String>,
    pub bit_error_rate: Option<f64>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpatialForensicsCard {
    pub status: String,
    #[serde(default)]
    pub executed: bool,
    pub cryptographic_tile_status: String,
    pub localization_backend: Option<String>,
    pub mismatched_tile_count: Option<u32>,
    pub total_tile_count: Option<u64>,
    pub mismatched_coords: Vec<[u32; 2]>,
    pub has_heatmap_overlay: bool,
    pub overlay_calibrated_probabilities: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemporalForensicsCard {
    pub status: String,
    #[serde(default)]
    pub executed: bool,
    pub temporal_commitment_status: Option<String>,
    pub sampling_strategy: Option<String>,
    pub sampled_frames: usize,
    pub frame_coverage_ratio: Option<f64>,
    pub temporal_span_coverage_ratio: Option<f64>,
    pub unexamined_intervals: Vec<serde_json::Value>,
    pub candidate_segments: Vec<serde_json::Value>,
    pub calibrated_video_score: Option<f64>,
    pub benign_confounders: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WarningTiers {
    pub raw_observations: Vec<String>,
    pub benign_explanations: Vec<String>,
    pub conflicting_evidence: Vec<serde_json::Value>,
    pub review_worthy_findings: Vec<String>,
    pub verified_cryptographic_failures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub verdict_class: String,
    pub primary_explanation: String,
    pub requires_human_review: bool,
    pub epistemic_disclosures: Vec<String>,
    pub explicit_limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineSection {
    pub product_version: String,
    pub c2pa_sdk_version: String,
    pub policy_version: String,
    pub runtime_versions: BTreeMap<String, String>,
    pub model_versions: Vec<ModelVersionRef>,
}

/// Unified public audit report matching `schemas/audit-report.v1.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnifiedAuditReport {
    pub schema_version: String,
    pub report_id: String,
    pub generated_at: String,
    pub redacted: bool,
    pub engine: EngineSection,
    pub media: MediaSection,
    pub execution: ExecutionSection,
    pub cryptographic_provenance: CryptographicProvenanceCard,
    pub proactive_watermarks: ProactiveWatermarkCard,
    pub spatial_forensics: SpatialForensicsCard,
    pub temporal_forensics: TemporalForensicsCard,
    pub warning_tiers: WarningTiers,
    pub summary: AuditSummary,
    pub raw_observations: Vec<EvidenceRecord>,
}

impl From<RuntimeVersionInfo> for EngineSection {
    fn from(info: RuntimeVersionInfo) -> Self {
        Self {
            product_version: info.product_version,
            c2pa_sdk_version: info.c2pa_sdk_version,
            policy_version: info.policy_version,
            runtime_versions: info.runtime_versions,
            model_versions: Vec::new(),
        }
    }
}

/// Derive a safe display label respecting shareable default redaction (`M10-T28`) cross-platform.
#[must_use]
pub fn sanitize_source_label(raw: &str, mode: RedactMode) -> String {
    match mode {
        RedactMode::ShareableDefault => raw
            .trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .map_or_else(|| "redacted-media".into(), ToString::to_string),
        RedactMode::FullLocal => raw.to_string(),
    }
}

#[must_use]
pub fn default_epistemic_disclosures() -> Vec<String> {
    vec![
        "A valid digital signature proves cryptographic key possession over bytes at signing time, never factual real-world truthfulness (Rule 6).".into(),
        "Missing C2PA provenance or missing watermarks is NOT proof of tampering; legacy cameras and platforms strip or omit credentials (Rule 7).".into(),
        "Spatial, classical, and temporal forensic indicators are heuristic anomalies with benign confounders, never cryptographic proof (Rule 8).".into(),
    ]
}

#[must_use]
pub fn mode_string(mode: ExecutionMode) -> String {
    match mode {
        ExecutionMode::OfflineStrict => "offline_strict".into(),
        ExecutionMode::CachedTrustBundle => "cached_trust_bundle".into(),
        ExecutionMode::OnlineAuthorized => "offline_strict".into(),
    }
}

#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_csv_cell(raw: &str) -> String {
    let guarded = if raw.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    let escaped = guarded.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

#[must_use]
pub fn render_csv_header() -> &'static str {
    "report_id,asset_id,media_type,format,verdict_class,c2pa_status,trust_state,content_binding,spatial_status,temporal_status,requires_human_review"
}

#[must_use]
pub fn render_csv_row(report: &UnifiedAuditReport) -> String {
    [
        sanitize_csv_cell(&report.report_id),
        sanitize_csv_cell(&report.media.asset_id),
        sanitize_csv_cell(&report.media.media_type),
        sanitize_csv_cell(&report.media.format),
        sanitize_csv_cell(&report.summary.verdict_class),
        sanitize_csv_cell(&report.cryptographic_provenance.status),
        sanitize_csv_cell(&report.cryptographic_provenance.trust_state),
        sanitize_csv_cell(&report.cryptographic_provenance.content_binding_status),
        sanitize_csv_cell(&report.spatial_forensics.status),
        sanitize_csv_cell(&report.temporal_forensics.status),
        sanitize_csv_cell(if report.summary.requires_human_review {
            "true"
        } else {
            "false"
        }),
    ]
    .join(",")
}

#[must_use]
pub fn render_human_report(report: &UnifiedAuditReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== CRYPTOLENS PRISM Audit Report ({}) ===",
        report.engine.product_version
    ));
    lines.push(format!("Report ID      : {}", report.report_id));
    lines.push(format!("Media SHA-256  : {}", report.media.asset_id));
    lines.push(format!(
        "Media          : {} ({}, {} bytes, label: {})",
        report.media.media_type,
        report.media.format,
        report.media.file_size_bytes,
        report.media.source_label
    ));
    if let Some(dim) = &report.media.dimensions {
        lines.push(format!("Dimensions     : {}x{}", dim.width, dim.height));
    }
    lines.push(format!(
        "Execution      : profile={} mode={} backend={} network_egress={}",
        report.execution.profile,
        report.execution.mode,
        report.execution.actual_backend,
        report.execution.network_egress_allowed
    ));
    lines.push(format!("Verdict Class  : {}", report.summary.verdict_class));
    lines.push(format!(
        "Summary        : {}",
        report.summary.primary_explanation
    ));
    lines.push(format!(
        "C2PA Card      : status={} manifest={} sig_valid={} trust={} binding={}",
        report.cryptographic_provenance.status,
        report.cryptographic_provenance.manifest_present,
        report.cryptographic_provenance.claim_signature_valid,
        report.cryptographic_provenance.trust_state,
        report.cryptographic_provenance.content_binding_status
    ));
    lines.push(format!(
        "Spatial Card   : status={} tile_status={} backend={}",
        report.spatial_forensics.status,
        report.spatial_forensics.cryptographic_tile_status,
        report
            .spatial_forensics
            .localization_backend
            .as_deref()
            .unwrap_or("none")
    ));
    lines.push(format!(
        "Temporal Card  : status={} commitment={} sampled={} calibrated_video_score=null",
        report.temporal_forensics.status,
        report
            .temporal_forensics
            .temporal_commitment_status
            .as_deref()
            .unwrap_or("none"),
        report.temporal_forensics.sampled_frames
    ));
    if !report
        .warning_tiers
        .verified_cryptographic_failures
        .is_empty()
    {
        lines.push(format!(
            "Crypto Failures: {}",
            report
                .warning_tiers
                .verified_cryptographic_failures
                .join(" | ")
        ));
    }
    if !report.warning_tiers.review_worthy_findings.is_empty() {
        lines.push(format!(
            "Review Findings: {}",
            report.warning_tiers.review_worthy_findings.join(" | ")
        ));
    }
    if !report.warning_tiers.benign_explanations.is_empty() {
        lines.push(format!(
            "Benign Alt.    : {}",
            report.warning_tiers.benign_explanations.join(" | ")
        ));
    }
    lines.push("Disclosures    :".into());
    for d in &report.summary.epistemic_disclosures {
        lines.push(format!("  - {d}"));
    }
    lines.join("\n")
}

/// Render strictly escaped, offline self-contained HTML without any remote scripts or assets (`M10-T28`).
#[must_use]
pub fn render_html_report(report: &UnifiedAuditReport) -> String {
    let mut rows = String::new();
    let pairs = [
        ("Report ID", report.report_id.clone()),
        ("Generated At", report.generated_at.clone()),
        ("Asset SHA-256", report.media.asset_id.clone()),
        ("Source Label", report.media.source_label.clone()),
        (
            "Media Type / Format",
            format!("{} / {}", report.media.media_type, report.media.format),
        ),
        (
            "Execution",
            format!(
                "profile={} | mode={} | backend={}",
                report.execution.profile, report.execution.mode, report.execution.actual_backend
            ),
        ),
        ("Verdict Class", report.summary.verdict_class.clone()),
        (
            "Primary Explanation",
            report.summary.primary_explanation.clone(),
        ),
        (
            "C2PA Provenance",
            format!(
                "status={} | trust={} | binding={}",
                report.cryptographic_provenance.status,
                report.cryptographic_provenance.trust_state,
                report.cryptographic_provenance.content_binding_status
            ),
        ),
        (
            "Watermark (Advisory)",
            format!(
                "status={} | bound_to_signed_manifest={}",
                report.proactive_watermarks.status,
                report.proactive_watermarks.bound_to_signed_manifest
            ),
        ),
        (
            "Spatial Forensics",
            format!(
                "status={} | tile_status={}",
                report.spatial_forensics.status, report.spatial_forensics.cryptographic_tile_status
            ),
        ),
        (
            "Temporal Forensics",
            format!(
                "status={} | sampled_frames={} | calibrated_video_score=null",
                report.temporal_forensics.status, report.temporal_forensics.sampled_frames
            ),
        ),
    ];
    for (k, v) in pairs {
        rows.push_str("<tr><th>");
        rows.push_str(&escape_html(k));
        rows.push_str("</th><td>");
        rows.push_str(&escape_html(&v));
        rows.push_str("</td></tr>\n");
    }

    let disclosures: String = report
        .summary
        .epistemic_disclosures
        .iter()
        .chain(report.summary.explicit_limitations.iter())
        .map(|s| format!("<li>{}</li>", escape_html(s)))
        .collect::<Vec<_>>()
        .join("\n");

    let failures: String = report
        .warning_tiers
        .verified_cryptographic_failures
        .iter()
        .map(|s| format!("<li>{}</li>", escape_html(s)))
        .collect::<Vec<_>>()
        .join("\n");

    let review_notes: String = report
        .warning_tiers
        .review_worthy_findings
        .iter()
        .map(|s| format!("<li>{}</li>", escape_html(s)))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>CRYPTOLENS PRISM Audit Report</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; color: #0f172a; background: #f8fafc; }}
header {{ border-bottom: 2px solid #cbd5e1; padding-bottom: 0.75rem; margin-bottom: 1.5rem; }}
table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #cbd5e1; margin-bottom: 1.5rem; }}
th, td {{ text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
th {{ width: 240px; background: #f1f5f9; font-weight: 600; }}
.panel {{ background: #fff; border: 1px solid #cbd5e1; padding: 1rem; margin-bottom: 1rem; }}
</style>
</head>
<body>
<header>
  <h1>CRYPTOLENS PRISM Offline Verification Report</h1>
  <p>Schema: <code>{schema}</code> | Engine: <code>{ver}</code> | Redacted: <code>{redacted}</code></p>
</header>
<table>
<tbody>
{rows}
</tbody>
</table>
<section class="panel">
  <h2>Verified Cryptographic Failures</h2>
  <ul>{failures}</ul>
  <h2>Review-Worthy Findings</h2>
  <ul>{review_notes}</ul>
</section>
<section class="panel">
  <h2>Epistemic Disclosures &amp; Limitations</h2>
  <ul>{disclosures}</ul>
</section>
</body>
</html>
"#,
        schema = escape_html(&report.schema_version),
        ver = escape_html(&report.engine.product_version),
        redacted = report.redacted,
        rows = rows,
        failures = if failures.is_empty() {
            "<li>None recorded.</li>".into()
        } else {
            failures
        },
        review_notes = if review_notes.is_empty() {
            "<li>None recorded.</li>".into()
        } else {
            review_notes
        },
        disclosures = disclosures,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSourceMedia {
    pub asset_id: String,
    pub format: String,
    pub file_size_bytes: usize,
    pub media_retained: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleArtifactEntry {
    pub relative_path: String,
    pub role: String,
    pub sha256: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleEngineInfo {
    pub product_version: String,
    pub model_versions: Vec<ModelVersionRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignature {
    pub algorithm: String,
    pub digest_sha256: String,
    pub signature_hex: String,
    pub signer_public_key_spki_pem: String,
    pub trust_scope: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundleManifest {
    pub schema_version: String,
    pub bundle_id: String,
    pub created_at: String,
    pub source_media: BundleSourceMedia,
    pub audit_report_digest: String,
    pub artifacts: Vec<BundleArtifactEntry>,
    pub engine: BundleEngineInfo,
    pub integrity_mode: String,
    pub bundle_signature: Option<BundleSignature>,
    pub legal_disclaimer: String,
}

fn canonical_unsigned_bundle_payload(m: &EvidenceBundleManifest) -> Result<String, EngineError> {
    let val = serde_json::json!({
        "schema_version": m.schema_version,
        "bundle_id": m.bundle_id,
        "created_at": m.created_at,
        "source_media": m.source_media,
        "audit_report_digest": m.audit_report_digest,
        "artifacts": m.artifacts,
        "engine": m.engine,
        "integrity_mode": m.integrity_mode,
        "legal_disclaimer": m.legal_disclaimer,
    });
    canonical_json_string(&val).map_err(Into::into)
}

fn is_valid_sha256_prefixed(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(crate) fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Strictly confine a relative artifact path (blocking UNC, drive prefixes, ADS colons, traversal,
/// reserved device names, invisible bidi overrides, and case collisions).
pub fn validate_bundle_rel_path(raw: &str) -> Result<PathBuf, EngineError> {
    if raw.is_empty() || raw.len() > 240 {
        return Err(EngineError::BundleVerification(
            "Bundle artifact path empty or exceeds 240 chars".into(),
        ));
    }
    if raw != raw.trim() || raw.contains('\\') || raw.contains(':') || raw.starts_with('/') {
        return Err(EngineError::BundleVerification(format!(
            "Unsafe delimiter, whitespace edge, prefix, or ADS colon in bundle path: {raw}"
        )));
    }
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
            || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*')
        {
            return Err(EngineError::BundleVerification(format!(
                "Disallowed control/invisible/wildcard character in bundle path: {raw}"
            )));
        }
    }

    let mut clean = PathBuf::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
            return Err(EngineError::BundleVerification(format!(
                "Unsafe path segment in bundle path: {raw}"
            )));
        }
        if is_windows_reserved_device_name(seg) {
            return Err(EngineError::BundleVerification(format!(
                "Reserved Windows device name in bundle path: {raw}"
            )));
        }
        clean.push(seg);
    }

    let p = Path::new(raw);
    if p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(EngineError::BundleVerification(format!(
            "Non-relative component in bundle path: {raw}"
        )));
    }
    Ok(clean)
}

fn ensure_no_symlink_components(base_dir: &Path, rel: &Path) -> Result<(), EngineError> {
    if let Ok(bm) = std::fs::symlink_metadata(base_dir) {
        if is_reparse_or_symlink(&bm) || !bm.is_dir() {
            return Err(EngineError::BundleVerification(
                "Bundle base directory is missing, not a directory, or a symlink/reparse point"
                    .into(),
            ));
        }
    }
    let mut cur = base_dir.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if is_reparse_or_symlink(&meta) {
                return Err(EngineError::BundleVerification(format!(
                    "Symlink/reparse point rejected in bundle confinement: {}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

fn read_confined_regular_file(
    base_dir: &Path,
    base_canon: &Path,
    rel: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, EngineError> {
    // Note: User-space symlink_metadata + canonicalize reduces traversal risk on static paths but does not
    // eliminate kernel-level TOCTOU on shared mutable directories without O_NOFOLLOW/openat2.
    ensure_no_symlink_components(base_dir, rel)?;
    let target = base_dir.join(rel);
    let meta = std::fs::symlink_metadata(&target).map_err(|e| {
        EngineError::IoFailure(format!(
            "Missing or inaccessible bundle file {}: {e}",
            rel.display()
        ))
    })?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(EngineError::BundleVerification(format!(
            "Bundle entry is not a regular non-symlink file: {}",
            rel.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(EngineError::ResourceLimit(format!(
            "Bundle file {} ({} bytes) exceeds limit ({max_bytes} bytes)",
            rel.display(),
            meta.len()
        )));
    }
    let target_canon = std::fs::canonicalize(&target).map_err(|e| {
        EngineError::IoFailure(format!("Failed canonicalizing {}: {e}", rel.display()))
    })?;
    if !target_canon.starts_with(base_canon) {
        return Err(EngineError::BundleVerification(format!(
            "Canonicalized path escaped bundle directory: {}",
            rel.display()
        )));
    }
    let f = OpenOptions::new()
        .read(true)
        .open(&target)
        .map_err(|e| EngineError::IoFailure(format!("Failed opening {}: {e}", rel.display())))?;
    let mut buf = Vec::new();
    f.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| EngineError::IoFailure(format!("Failed reading {}: {e}", rel.display())))?;
    if buf.len() > max_bytes {
        return Err(EngineError::ResourceLimit(format!(
            "Bundle file {} grew beyond limit ({max_bytes} bytes) during read",
            rel.display()
        )));
    }
    Ok(buf)
}

fn write_confined_exclusive(base_dir: &Path, rel: &Path, bytes: &[u8]) -> Result<(), EngineError> {
    ensure_no_symlink_components(base_dir, rel)?;
    let target = base_dir.join(rel);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| EngineError::IoFailure(format!("Bundle mkdir failed: {e}")))?;
        ensure_no_symlink_components(base_dir, rel.parent().unwrap_or_else(|| Path::new("")))?;
    }
    if std::fs::symlink_metadata(&target).is_ok() {
        return Err(EngineError::BundleVerification(format!(
            "Refusing to overwrite existing bundle file '{}'; use a fresh bundle directory",
            rel.display()
        )));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .map_err(|e| {
            EngineError::IoFailure(format!(
                "Exclusive bundle write failed for {}: {e}",
                rel.display()
            ))
        })?;
    use std::io::Write;
    f.write_all(bytes).map_err(|e| {
        EngineError::IoFailure(format!("Bundle write failed for {}: {e}", rel.display()))
    })?;
    f.sync_all().map_err(|e| {
        EngineError::IoFailure(format!("Bundle sync failed for {}: {e}", rel.display()))
    })
}

/// Write a local verifiable evidence bundle containing report JSON, HTML, and SHA-256 manifest
/// (without copying source media) plus optional ES256 report attestation (`M10-T29`, `M11-T05`).
pub fn write_evidence_bundle(
    bundle_dir: &Path,
    report: &UnifiedAuditReport,
    extra_artifacts: &[(&str, &str, &[u8])],
    signing_key_pem: Option<&Zeroizing<String>>,
) -> Result<EvidenceBundleManifest, EngineError> {
    if extra_artifacts.len() + 2 > BUNDLE_MAX_ARTIFACTS {
        return Err(EngineError::ResourceLimit(
            "Too many artifacts for bounded evidence bundle".into(),
        ));
    }
    if let Ok(bm) = std::fs::symlink_metadata(bundle_dir) {
        if is_reparse_or_symlink(&bm) {
            return Err(EngineError::BundleVerification(
                "Target bundle directory must not be a symlink/reparse point".into(),
            ));
        }
    }
    std::fs::create_dir_all(bundle_dir)
        .map_err(|e| EngineError::IoFailure(format!("Failed creating bundle directory: {e}")))?;
    let base_meta = std::fs::symlink_metadata(bundle_dir)
        .map_err(|e| EngineError::IoFailure(format!("Failed checking bundle directory: {e}")))?;
    if is_reparse_or_symlink(&base_meta) || !base_meta.is_dir() {
        return Err(EngineError::BundleVerification(
            "Target bundle path is not a regular non-symlink directory".into(),
        ));
    }

    let report_json = canonical_json_string(report)?;
    let report_bytes = report_json.as_bytes();
    if report_bytes.len() > BUNDLE_MAX_SINGLE_ARTIFACT_BYTES {
        return Err(EngineError::ResourceLimit(
            "Serialized audit report exceeds maximum artifact byte limit".into(),
        ));
    }
    let report_digest = sha256_prefixed(report_bytes);
    let html = render_html_report(report);
    let html_bytes = html.as_bytes();

    let mut seen_lower = BTreeSet::new();
    seen_lower.insert("audit_report.json".to_string());
    seen_lower.insert("audit_report.html".to_string());
    seen_lower.insert("bundle_manifest.json".to_string());

    let mut validated_extras = Vec::new();
    let mut cumulative_bytes = report_bytes.len() + html_bytes.len();
    for (rel, role, content) in extra_artifacts {
        if role.trim().is_empty() || *role == "audit_report_json" || *role == "audit_report_html" {
            return Err(EngineError::BundleVerification(format!(
                "Invalid or reserved extra bundle artifact role: {role}"
            )));
        }
        let rel_path = validate_bundle_rel_path(rel)?;
        let low = rel.to_ascii_lowercase();
        if !seen_lower.insert(low) {
            return Err(EngineError::BundleVerification(format!(
                "Case-insensitive duplicate or reserved bundle path rejected: {rel}"
            )));
        }
        if content.len() > BUNDLE_MAX_SINGLE_ARTIFACT_BYTES {
            return Err(EngineError::ResourceLimit(format!(
                "Bundle artifact {rel} exceeds max single artifact bytes"
            )));
        }
        cumulative_bytes = cumulative_bytes.saturating_add(content.len());
        if cumulative_bytes > BUNDLE_MAX_TOTAL_BYTES {
            return Err(EngineError::ResourceLimit(
                "Cumulative evidence bundle bytes exceed limit".into(),
            ));
        }
        validated_extras.push((rel_path, (*rel).to_string(), (*role).to_string(), *content));
    }

    // Write all artifacts using exclusive create_new + symlink checks
    write_confined_exclusive(bundle_dir, Path::new("audit_report.json"), report_bytes)?;
    write_confined_exclusive(bundle_dir, Path::new("audit_report.html"), html_bytes)?;

    let mut artifacts = vec![
        BundleArtifactEntry {
            relative_path: "audit_report.json".into(),
            role: "audit_report_json".into(),
            sha256: report_digest.clone(),
            size_bytes: report_bytes.len(),
        },
        BundleArtifactEntry {
            relative_path: "audit_report.html".into(),
            role: "audit_report_html".into(),
            sha256: sha256_prefixed(html_bytes),
            size_bytes: html_bytes.len(),
        },
    ];

    for (rel_path, rel_str, role, content) in validated_extras {
        write_confined_exclusive(bundle_dir, &rel_path, content)?;
        artifacts.push(BundleArtifactEntry {
            relative_path: rel_str,
            role,
            sha256: sha256_prefixed(content),
            size_bytes: content.len(),
        });
    }

    let mut manifest = EvidenceBundleManifest {
        schema_version: EVIDENCE_BUNDLE_SCHEMA_VERSION.into(),
        bundle_id: format!(
            "bundle-{}",
            report.report_id.trim_start_matches("report-")
        ),
        created_at: Utc::now().to_rfc3339(),
        source_media: BundleSourceMedia {
            asset_id: report.media.asset_id.clone(),
            format: report.media.format.clone(),
            file_size_bytes: report.media.file_size_bytes,
            media_retained: false,
        },
        audit_report_digest: report_digest,
        artifacts,
        engine: BundleEngineInfo {
            product_version: report.engine.product_version.clone(),
            model_versions: report.engine.model_versions.clone(),
        },
        integrity_mode: if signing_key_pem.is_some() {
            "signed_es256_report_attestation".into()
        } else {
            "unsigned_hash_manifest".into()
        },
        bundle_signature: None,
        legal_disclaimer: "Cryptographic digest/signature attests strictly to integrity of exported report artifacts in this bundle; it does NOT establish legal admissibility, notarization, official chain of custody, or media truthfulness.".into(),
    };

    if let Some(key_pem) = signing_key_pem {
        let signing_key = SigningKey::from_pkcs8_pem(key_pem.as_str()).map_err(|e| {
            EngineError::BundleVerification(format!(
                "Failed loading P-256 PKCS#8 key for bundle signing: {e}"
            ))
        })?;
        let verifying_key = VerifyingKey::from(&signing_key);
        let pub_pem = verifying_key
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| EngineError::BundleVerification(format!("SPKI encode failed: {e}")))?;
        let payload = canonical_unsigned_bundle_payload(&manifest)?;
        let sig: Signature = signing_key.sign(payload.as_bytes());
        manifest.bundle_signature = Some(BundleSignature {
            algorithm: "ES256".into(),
            digest_sha256: sha256_prefixed(payload.as_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
            signer_public_key_spki_pem: pub_pem,
            trust_scope: "REPORT_INTEGRITY_ONLY".into(),
            note: "Verifies that this local report bundle matches the signer's ephemeral or local attestation key; does not establish third-party trust or media authenticity.".into(),
        });
    }

    let manifest_json = canonical_json_string(&manifest)?;
    write_confined_exclusive(
        bundle_dir,
        Path::new("bundle_manifest.json"),
        manifest_json.as_bytes(),
    )?;

    Ok(manifest)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleVerifyPolicy {
    pub require_signature: bool,
    pub expected_signer_spki_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerificationOutcome {
    pub schema_version: String,
    pub integrity_mode: String,
    pub all_artifact_hashes_valid: bool,
    pub report_digest_valid: bool,
    pub signature_present: bool,
    pub signature_math_valid: bool,
    pub policy_satisfied: bool,
    pub trust_status: String,
    pub trust_scope: String,
    pub verified_files: usize,
    pub failures: Vec<String>,
}

/// Independently verify all artifact hashes, mandatory reports, canonical digest, confinement,
/// and ES256 signature under default permissive signature-optional policy.
pub fn verify_evidence_bundle(bundle_dir: &Path) -> Result<BundleVerificationOutcome, EngineError> {
    verify_evidence_bundle_with_policy(bundle_dir, &BundleVerifyPolicy::default())
}

/// Fail-closed bundle verifier enforcing explicit signature & expected signer policies (`M11-T04`, `M11-T05`, `M11-T13`).
#[allow(clippy::too_many_lines)]
/// Parse and structurally validate untrusted `bundle_manifest.json` bytes purely in memory
/// (also used by libFuzzer targets without touching disk).
pub fn parse_and_validate_bundle_manifest_bytes(
    raw_bytes: &[u8],
) -> Result<EvidenceBundleManifest, EngineError> {
    if raw_bytes.len() > BUNDLE_MAX_MANIFEST_BYTES {
        return Err(EngineError::BundleVerification(
            "Bundle manifest exceeds size limit".into(),
        ));
    }
    let raw = std::str::from_utf8(raw_bytes).map_err(|_| {
        EngineError::BundleVerification("Bundle manifest is not valid UTF-8".into())
    })?;
    let manifest: EvidenceBundleManifest = serde_json::from_str(raw)
        .map_err(|e| EngineError::BundleVerification(format!("Invalid bundle JSON: {e}")))?;

    if manifest.schema_version != EVIDENCE_BUNDLE_SCHEMA_VERSION {
        return Err(EngineError::BundleVerification(format!(
            "Unsupported bundle schema version: {}",
            manifest.schema_version
        )));
    }
    if manifest.artifacts.len() > BUNDLE_MAX_ARTIFACTS {
        return Err(EngineError::BundleVerification(format!(
            "Artifact count {} exceeds max {BUNDLE_MAX_ARTIFACTS}",
            manifest.artifacts.len()
        )));
    }
    for art in &manifest.artifacts {
        validate_bundle_rel_path(&art.relative_path)?;
    }
    if let Some(sig) = &manifest.bundle_signature {
        let _ = hex::decode(&sig.signature_hex)
            .map_err(|e| EngineError::BundleVerification(format!("Invalid signature hex: {e}")))?;
        let _ = VerifyingKey::from_public_key_pem(&sig.signer_public_key_spki_pem)
            .map_err(|e| EngineError::BundleVerification(format!("Invalid SPKI PEM: {e}")))?;
    }
    Ok(manifest)
}

pub fn verify_evidence_bundle_with_policy(
    bundle_dir: &Path,
    policy: &BundleVerifyPolicy,
) -> Result<BundleVerificationOutcome, EngineError> {
    let meta_in = std::fs::symlink_metadata(bundle_dir)
        .map_err(|e| EngineError::IoFailure(format!("Cannot inspect bundle target: {e}")))?;
    if is_reparse_or_symlink(&meta_in) {
        return Err(EngineError::BundleVerification(
            "Bundle target must not be a symlink or reparse point".into(),
        ));
    }

    let (base_dir, manifest_rel) = if meta_in.is_file() {
        let parent = bundle_dir.parent().ok_or_else(|| {
            EngineError::BundleVerification("Bundle has no parent directory".into())
        })?;
        let fname = bundle_dir
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| EngineError::BundleVerification("Invalid manifest filename".into()))?;
        (parent.to_path_buf(), PathBuf::from(fname))
    } else if meta_in.is_dir() {
        (
            bundle_dir.to_path_buf(),
            PathBuf::from("bundle_manifest.json"),
        )
    } else {
        return Err(EngineError::BundleVerification(
            "Bundle target must be a regular directory or bundle_manifest.json file".into(),
        ));
    };

    let base_canon = std::fs::canonicalize(&base_dir).map_err(|e| {
        EngineError::IoFailure(format!("Failed canonicalizing bundle directory: {e}"))
    })?;
    let raw_bytes = read_confined_regular_file(
        &base_dir,
        &base_canon,
        &manifest_rel,
        BUNDLE_MAX_MANIFEST_BYTES,
    )?;
    let raw = String::from_utf8(raw_bytes).map_err(|_| {
        EngineError::BundleVerification("Bundle manifest is not valid UTF-8".into())
    })?;
    let manifest: EvidenceBundleManifest = serde_json::from_str(&raw)
        .map_err(|e| EngineError::BundleVerification(format!("Invalid bundle JSON: {e}")))?;

    if manifest.schema_version != EVIDENCE_BUNDLE_SCHEMA_VERSION {
        return Err(EngineError::BundleVerification(format!(
            "Unsupported bundle schema version: {}",
            manifest.schema_version
        )));
    }

    let mut failures = Vec::new();
    if manifest.source_media.media_retained {
        failures.push("Invalid bundle source_media: media_retained must be false".into());
    }
    if !is_valid_sha256_prefixed(&manifest.source_media.asset_id) {
        failures.push("Invalid source_media.asset_id digest format".into());
    }
    if !is_valid_sha256_prefixed(&manifest.audit_report_digest) {
        failures.push("Invalid audit_report_digest format".into());
    }
    if manifest.artifacts.is_empty() {
        failures.push("Evidence bundle contains an empty artifacts array".into());
    }
    if manifest.artifacts.len() > BUNDLE_MAX_ARTIFACTS {
        failures.push(format!(
            "Artifact count {} exceeds bounded max {}",
            manifest.artifacts.len(),
            BUNDLE_MAX_ARTIFACTS
        ));
    }

    match (manifest.integrity_mode.as_str(), &manifest.bundle_signature) {
        ("unsigned_hash_manifest", None) => {}
        ("unsigned_hash_manifest", Some(_)) => failures.push(
            "Inconsistent manifest: unsigned_hash_manifest must not include bundle_signature"
                .into(),
        ),
        ("signed_es256_report_attestation", Some(_)) => {}
        ("signed_es256_report_attestation", None) => failures.push(
            "Inconsistent manifest: signed_es256_report_attestation missing bundle_signature"
                .into(),
        ),
        (other, _) => failures.push(format!("Unsupported bundle integrity_mode: {other}")),
    }

    let mut verified_files = 0_usize;
    let mut cumulative_bytes = 0_usize;
    let mut report_digest_valid = false;
    let mut has_audit_json = false;
    let mut has_audit_html = false;
    let mut seen_paths = BTreeSet::new();
    let mut json_role_count = 0_usize;
    let mut html_role_count = 0_usize;

    for art in &manifest.artifacts {
        if art.role.trim().is_empty() {
            failures.push(format!("Artifact {} has empty role", art.relative_path));
        }
        if art.role == "audit_report_json" {
            json_role_count += 1;
        } else if art.role == "audit_report_html" {
            html_role_count += 1;
        }
        let Ok(rel_clean) = validate_bundle_rel_path(&art.relative_path) else {
            failures.push(format!(
                "Unsafe artifact path rejected: {}",
                art.relative_path
            ));
            continue;
        };
        let low = art.relative_path.to_ascii_lowercase();
        if !seen_paths.insert(low.clone()) {
            failures.push(format!(
                "Duplicate or case-colliding artifact path in bundle: {}",
                art.relative_path
            ));
            continue;
        }
        if low == "bundle_manifest.json" {
            failures.push("bundle_manifest.json must not list itself in artifacts".into());
            continue;
        }

        if cumulative_bytes.saturating_add(art.size_bytes) > BUNDLE_MAX_TOTAL_BYTES {
            failures.push("Declared cumulative artifact bytes exceed bundle safety limit".into());
            break;
        }

        match read_confined_regular_file(
            &base_dir,
            &base_canon,
            &rel_clean,
            BUNDLE_MAX_SINGLE_ARTIFACT_BYTES,
        ) {
            Ok(bytes) => {
                cumulative_bytes = cumulative_bytes.saturating_add(bytes.len());
                if cumulative_bytes > BUNDLE_MAX_TOTAL_BYTES {
                    failures.push("Actual cumulative artifact bytes exceed bundle limit".into());
                    break;
                }
                let actual = sha256_prefixed(&bytes);
                if actual != art.sha256 {
                    failures.push(format!(
                        "Digest mismatch for {}: expected {}, got {actual}",
                        art.relative_path, art.sha256
                    ));
                } else if bytes.len() != art.size_bytes {
                    failures.push(format!("Size mismatch for {}", art.relative_path));
                } else {
                    verified_files += 1;
                    if art.relative_path == "audit_report.json" {
                        has_audit_json = true;
                        if art.role != "audit_report_json" {
                            failures.push(format!(
                                "audit_report.json role mismatch: expected audit_report_json, got {}",
                                art.role
                            ));
                        }
                        match serde_json::from_slice::<UnifiedAuditReport>(&bytes) {
                            Ok(parsed_report) => {
                                if parsed_report.schema_version != PUBLIC_AUDIT_SCHEMA_VERSION
                                    && parsed_report.schema_version
                                        != LEGACY_AUDIT_SCHEMA_VERSION_V1
                                {
                                    failures.push(format!(
                                        "Unsupported audit_report schema_version: {}",
                                        parsed_report.schema_version
                                    ));
                                } else {
                                    if let Ok(canon) = canonical_json_string(&parsed_report) {
                                        report_digest_valid = sha256_prefixed(canon.as_bytes())
                                            == manifest.audit_report_digest;
                                    }
                                    if !report_digest_valid {
                                        failures.push(
                                            "audit_report.json canonical digest mismatch".into(),
                                        );
                                    }
                                    if parsed_report.media.asset_id
                                        != manifest.source_media.asset_id
                                        || parsed_report.media.format
                                            != manifest.source_media.format
                                        || parsed_report.media.file_size_bytes
                                            != manifest.source_media.file_size_bytes
                                    {
                                        failures.push(
                                            "source_media identity mismatch against audit_report.json".into(),
                                        );
                                    }
                                }
                            }
                            Err(e) => failures.push(format!("Malformed audit_report.json: {e}")),
                        }
                    } else if art.relative_path == "audit_report.html" {
                        has_audit_html = true;
                        if art.role != "audit_report_html" {
                            failures.push(format!(
                                "audit_report.html role mismatch: expected audit_report_html, got {}",
                                art.role
                            ));
                        }
                    }
                }
            }
            Err(e) => failures.push(format!(
                "Artifact read/confinement failed for {}: {e}",
                art.relative_path
            )),
        }
    }

    if !has_audit_json {
        failures.push("Mandatory artifact missing or unverified: audit_report.json".into());
    }
    if !has_audit_html {
        failures.push("Mandatory artifact missing or unverified: audit_report.html".into());
    }
    if json_role_count != 1 || html_role_count != 1 {
        failures.push(
            "Bundle must contain exactly one audit_report_json and one audit_report_html role"
                .into(),
        );
    }

    let mut signature_present = false;
    let mut signature_math_valid = false;
    let mut embedded_signer_key: Option<VerifyingKey> = None;

    if let Some(sig_block) = &manifest.bundle_signature {
        signature_present = true;
        if sig_block.algorithm != "ES256" || sig_block.trust_scope != "REPORT_INTEGRITY_ONLY" {
            failures.push("Unsupported bundle signature algorithm or trust_scope".into());
        } else {
            match (
                VerifyingKey::from_public_key_pem(&sig_block.signer_public_key_spki_pem),
                hex::decode(&sig_block.signature_hex),
                canonical_unsigned_bundle_payload(&manifest),
            ) {
                (Ok(vk), Ok(sig_bytes), Ok(payload)) => {
                    let expected_digest = sha256_prefixed(payload.as_bytes());
                    if expected_digest != sig_block.digest_sha256 {
                        failures.push("Signed payload digest mismatch".into());
                    } else if let Ok(sig) = Signature::from_slice(&sig_bytes) {
                        if vk.verify(payload.as_bytes(), &sig).is_ok() {
                            signature_math_valid = true;
                            embedded_signer_key = Some(vk);
                        } else {
                            failures.push("Bundle ES256 signature verification failed".into());
                        }
                    } else {
                        failures.push("Malformed ES256 signature bytes".into());
                    }
                }
                _ => failures.push("Invalid public key or signature metadata in bundle".into()),
            }
        }
    }

    let artifact_integrity_ok = failures.is_empty();
    let mut policy_satisfied = true;
    let mut signer_matched_expected = false;
    if let Some(exp_pem) = &policy.expected_signer_spki_pem {
        let exp_vk = VerifyingKey::from_public_key_pem(exp_pem).map_err(|e| {
            EngineError::InvalidArguments(format!("Invalid expected signer SPKI PEM: {e}"))
        })?;
        if !signature_present || !signature_math_valid {
            policy_satisfied = false;
            failures.push("Expected-signer policy requires a valid ES256 signature".into());
        } else if embedded_signer_key.as_ref() != Some(&exp_vk) {
            policy_satisfied = false;
            failures
                .push("Bundle signer public key does NOT match configured expected signer".into());
        } else {
            signer_matched_expected = true;
        }
    } else if policy.require_signature && (!signature_present || !signature_math_valid) {
        policy_satisfied = false;
        failures
            .push("Bundle signature required by verification policy but missing or invalid".into());
    }

    let all_artifact_hashes_valid = artifact_integrity_ok
        && !manifest.artifacts.is_empty()
        && verified_files == manifest.artifacts.len()
        && has_audit_json
        && has_audit_html
        && report_digest_valid;

    let trust_status = if !all_artifact_hashes_valid || !report_digest_valid {
        "FAILED_INTEGRITY_OR_STRUCTURE"
    } else if !policy_satisfied {
        if policy.expected_signer_spki_pem.is_some() {
            "FAILED_EXPECTED_SIGNER_MISMATCH"
        } else {
            "FAILED_POLICY_SIGNATURE_REQUIRED"
        }
    } else if signer_matched_expected {
        "EXPECTED_SIGNER_VERIFIED"
    } else if signature_present && signature_math_valid {
        "SELF_SIGNED_MATH_VALID_UNTRUSTED_ANCHOR"
    } else {
        "UNSIGNED_HASH_MANIFEST_ONLY"
    };

    Ok(BundleVerificationOutcome {
        schema_version: manifest.schema_version,
        integrity_mode: manifest.integrity_mode,
        all_artifact_hashes_valid,
        report_digest_valid,
        signature_present,
        signature_math_valid,
        policy_satisfied,
        trust_status: trust_status.into(),
        trust_scope: if signature_present {
            "REPORT_INTEGRITY_ONLY (self-contained public key, not third-party accredited)".into()
        } else {
            "UNSIGNED_HASH_MANIFEST_ONLY".into()
        },
        verified_files,
        failures,
    })
}
