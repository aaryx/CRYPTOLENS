use crate::c2pa_adapter::{
    build_c2pa_context, verify_c2pa_asset_bytes, C2paInspectOptions, C2paVerificationOutput,
};
use c2pa::Reader;
use cryptolens_policy::TrustPolicyConfig;
use cryptolens_types::{CryptolensError, PolicyConfig, TrustStatus};
use cryptolens_video::{
    inspect_bmff_bytes, VideoBoundsConfig, VideoMetadataRecord, VideoSupportStatus,
};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoProvenanceOutput {
    pub asset_id: String,
    pub support_status: VideoSupportStatus,
    pub metadata: VideoMetadataRecord,
    pub c2pa: Option<C2paVerificationOutput>,
    pub bmff_hard_binding_present: bool,
    pub bmff_hard_binding_valid: bool,
    pub claim_signature_valid: bool,
    pub claimed_actions: Vec<String>,
    pub ingredient_count: usize,
    pub trust_status: Option<TrustStatus>,
    pub timestamp_status: Option<String>,
    pub revocation_status: Option<String>,
    pub limitations: Vec<String>,
    pub failure_reason: Option<String>,
}

fn extract_claimed_actions(bytes: &[u8], options: &C2paInspectOptions) -> Vec<String> {
    let Ok(ctx) = build_c2pa_context(options) else {
        return Vec::new();
    };
    let mut cursor = Cursor::new(bytes);
    let reader_res = if let Some(sidecar) = &options.sidecar_manifest_bytes {
        Reader::from_context(ctx).with_manifest_data_and_stream(sidecar, "video/mp4", &mut cursor)
    } else {
        Reader::from_context(ctx).with_stream("video/mp4", &mut cursor)
    };
    let Ok(reader) = reader_res else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&reader.json()) else {
        return Vec::new();
    };
    let Some(act_label) = val.get("active_manifest").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    let Some(assertions) = val
        .get("manifests")
        .and_then(|m| m.get(act_label))
        .and_then(|am| am.get("assertions"))
        .and_then(|a| a.as_array())
    else {
        return Vec::new();
    };

    let mut actions_out = Vec::new();
    for assertion in assertions {
        let lbl = assertion
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if lbl.starts_with("c2pa.actions") {
            if let Some(arr) = assertion
                .get("data")
                .and_then(|d| d.get("actions"))
                .and_then(|a| a.as_array())
            {
                for act in arr {
                    if let Some(name) = act.get("action").and_then(|v| v.as_str()) {
                        actions_out.push(name.to_string());
                    }
                }
            }
        }
    }
    actions_out
}

/// Bounded ISO-BMFF inspection coupled with C2PA BMFF provenance verification (`M09-T06`).
/// Explicitly separates successful container parsing from cryptographic verification and trust.
pub fn verify_video_c2pa_bytes(
    bytes: &[u8],
    expected_extension: Option<&str>,
    policy: &PolicyConfig,
    trust_policy: &TrustPolicyConfig,
    options: &C2paInspectOptions,
    video_bounds: &VideoBoundsConfig,
) -> Result<VideoProvenanceOutput, CryptolensError> {
    let mut metadata = inspect_bmff_bytes(bytes, video_bounds);
    let mut limitations = metadata.limitations.clone();
    limitations.push(
        "C2PA MP4 provenance verifies container hash bindings, never real-world event truthfulness (Rule 6) or unsampled frame semantics.".into(),
    );

    if metadata.support_status != VideoSupportStatus::Supported {
        return Ok(VideoProvenanceOutput {
            asset_id: metadata.asset_id.clone(),
            support_status: metadata.support_status,
            failure_reason: metadata.failure_reason.clone(),
            metadata,
            c2pa: None,
            bmff_hard_binding_present: false,
            bmff_hard_binding_valid: false,
            claim_signature_valid: false,
            claimed_actions: Vec::new(),
            ingredient_count: 0,
            trust_status: None,
            timestamp_status: None,
            revocation_status: None,
            limitations,
        });
    }

    let c2pa_out =
        verify_c2pa_asset_bytes(bytes, expected_extension, policy, trust_policy, options)?;
    metadata.provenance_parsed_successfully = true;

    let bmff_match = c2pa_out
        .success_codes
        .iter()
        .any(|c| c == "assertion.bmffHash.match" || c == "assertion.boxesHash.match");
    let bmff_mismatch = c2pa_out.failure_codes.iter().any(|c| {
        c.contains("bmffHash.mismatch")
            || c.contains("boxesHash.mismatch")
            || c == "claim.hardBindings.missing"
    });
    let bmff_present = bmff_match || bmff_mismatch;

    let sig_valid = c2pa_out
        .success_codes
        .iter()
        .any(|c| c == "claimSignature.validated")
        && !c2pa_out
            .failure_codes
            .iter()
            .any(|c| c.starts_with("claimSignature."));

    let claimed_actions = if c2pa_out.manifest_present {
        extract_claimed_actions(bytes, options)
    } else {
        Vec::new()
    };

    let trust_status = c2pa_out
        .trust_assessment
        .as_ref()
        .map(|ta| ta.resolved_trust_status);
    let ts_status = c2pa_out
        .trust_assessment
        .as_ref()
        .map(|ta| format!("{:?}", ta.timestamp_status));
    let rev_status = c2pa_out
        .trust_assessment
        .as_ref()
        .map(|ta| format!("{:?}", ta.revocation_status));

    let trusted_ok = matches!(
        trust_status,
        Some(TrustStatus::TrustedVerified | TrustStatus::TrustedOfflineUnchecked)
    );
    let no_crypto_failures = c2pa_out.failure_codes.is_empty() && c2pa_out.unknown_codes.is_empty();

    let support_status = if c2pa_out.manifest_present
        && bmff_match
        && !bmff_mismatch
        && sig_valid
        && trusted_ok
        && no_crypto_failures
        && c2pa_out.report.primary_summary == "VERIFIED_PROVENANCE"
    {
        VideoSupportStatus::SuccessfullyVerified
    } else {
        VideoSupportStatus::PartiallyVerified
    };

    let failure_reason = if !c2pa_out.manifest_present {
        Some("NO_PROVENANCE_MANIFEST_IN_VIDEO".into())
    } else if !c2pa_out.failure_codes.is_empty() {
        Some(c2pa_out.failure_codes.join(", "))
    } else if !trusted_ok {
        Some(format!("SIGNER_NOT_POLICY_TRUSTED: {:?}", trust_status))
    } else {
        None
    };

    metadata.support_status = support_status;

    Ok(VideoProvenanceOutput {
        asset_id: c2pa_out.asset_id.clone(),
        support_status,
        ingredient_count: c2pa_out.provenance_graph.edges.len(),
        metadata,
        c2pa: Some(c2pa_out),
        bmff_hard_binding_present: bmff_present,
        bmff_hard_binding_valid: bmff_match && !bmff_mismatch,
        claim_signature_valid: sig_valid,
        claimed_actions,
        trust_status,
        timestamp_status: ts_status,
        revocation_status: rev_status,
        limitations,
        failure_reason,
    })
}
