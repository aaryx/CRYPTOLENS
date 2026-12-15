use crate::capabilities::{
    discover_native_capabilities, RuntimeVersionInfo, PUBLIC_AUDIT_SCHEMA_VERSION,
};
use crate::error::EngineError;
use crate::report::{
    default_epistemic_disclosures, mode_string, sanitize_source_label, AuditSummary,
    CryptographicProvenanceCard, EngineSection, ExecutionSection, MediaDimensions, MediaSection,
    ProactiveWatermarkCard, RedactMode, SpatialForensicsCard, TemporalForensicsCard,
    UnifiedAuditReport, WarningTiers,
};
use chrono::Utc;
use cryptolens_policy::{
    reconcile_v2, schedule_execution, ExecutionProfile, RuntimeResourceLimits,
    SchedulerInputDescriptor, TrustPolicyConfig,
};
use cryptolens_provenance::{
    inspect_media_bytes, verify_c2pa_asset_bytes, verify_video_c2pa_bytes, C2paInspectOptions,
};
use cryptolens_spatial::{
    canonicalize_image_bytes, verify_spatial_proof, CanonicalBounds, SpatialProofBundle,
};
use cryptolens_types::{sha256_prefixed, ExecutionMode, PolicyConfig};
use cryptolens_video::{
    inspect_bmff_bytes, verify_temporal_commitment, TemporalFrameDigest, TemporalSequenceBundle,
    VideoBoundsConfig, VideoSupportStatus,
};
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

pub trait ProgressSink {
    fn on_progress(&mut self, stage: &str, percent: u8, detail: &str);
}

#[derive(Debug, Default)]
pub struct NullProgressSink;

impl ProgressSink for NullProgressSink {
    fn on_progress(&mut self, _stage: &str, _percent: u8, _detail: &str) {}
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnifiedMediaInspection {
    pub asset_id: String,
    pub media_type: String,
    pub format: String,
    pub file_size_bytes: usize,
    pub dimensions: Option<MediaDimensions>,
    pub duration_secs: Option<f64>,
    pub container_metadata: Option<serde_json::Value>,
    pub supported: bool,
    pub rejection_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub profile: ExecutionProfile,
    pub mode: ExecutionMode,
    pub research_profile: bool,
    pub trust_anchors_pem: Option<String>,
    pub sidecar_manifest_bytes: Option<Vec<u8>>,
    pub validation_epoch: Option<u64>,
    pub spatial_proof_bundle: Option<SpatialProofBundle>,
    pub temporal_proof_bundle: Option<TemporalSequenceBundle>,
    pub temporal_decoded_frames: Option<Vec<TemporalFrameDigest>>,
    pub redact_mode: RedactMode,
    pub policy_config: PolicyConfig,
    pub video_bounds: VideoBoundsConfig,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            profile: ExecutionProfile::Fast,
            mode: ExecutionMode::OfflineStrict,
            research_profile: false,
            trust_anchors_pem: None,
            sidecar_manifest_bytes: None,
            validation_epoch: None,
            spatial_proof_bundle: None,
            temporal_proof_bundle: None,
            temporal_decoded_frames: None,
            redact_mode: RedactMode::ShareableDefault,
            policy_config: PolicyConfig::default(),
            video_bounds: VideoBoundsConfig::default(),
        }
    }
}

fn check_cancelled(cancel: &CancellationToken) -> Result<(), EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled(
            "Verification cancelled cleanly by caller".into(),
        ));
    }
    Ok(())
}

fn looks_like_mp4(bytes: &[u8], expected_ext: Option<&str>) -> bool {
    if expected_ext
        .map(|s| s.eq_ignore_ascii_case("mp4"))
        .unwrap_or(false)
    {
        return true;
    }
    bytes.len() >= 8 && &bytes[4..8] == b"ftyp"
}

/// Inspect JPEG, PNG, or monolithic H.264/AVC MP4 bytes cleanly without unbounded allocation (`M10-T04`).
pub fn inspect_media_contract(
    bytes: &[u8],
    expected_extension: Option<&str>,
    policy: &PolicyConfig,
    video_bounds: &VideoBoundsConfig,
) -> Result<UnifiedMediaInspection, EngineError> {
    if bytes.is_empty() {
        return Err(EngineError::UnsupportedMedia(
            "Empty 0-byte media file rejected".into(),
        ));
    }

    if looks_like_mp4(bytes, expected_extension) {
        let meta = inspect_bmff_bytes(bytes, video_bounds);
        return match meta.support_status {
            VideoSupportStatus::Supported => Ok(UnifiedMediaInspection {
                asset_id: meta.asset_id.clone(),
                media_type: "video".into(),
                format: "mp4".into(),
                file_size_bytes: meta.byte_len,
                dimensions: match (meta.width, meta.height) {
                    (Some(w), Some(h)) => Some(MediaDimensions {
                        width: w,
                        height: h,
                    }),
                    _ => None,
                },
                duration_secs: meta.duration_secs,
                container_metadata: serde_json::to_value(&meta).ok(),
                supported: true,
                rejection_reason: None,
            }),
            VideoSupportStatus::ResourceLimitExceeded => Err(EngineError::ResourceLimit(
                meta.failure_reason
                    .unwrap_or_else(|| "Video container exceeds resource limits".into()),
            )),
            VideoSupportStatus::Unsupported | VideoSupportStatus::Malformed => {
                Err(EngineError::UnsupportedMedia(
                    meta.failure_reason
                        .unwrap_or_else(|| "Unsupported or malformed MP4 container".into()),
                ))
            }
            _ => Err(EngineError::RuntimeFailure(
                "Unexpected video inspection state".into(),
            )),
        };
    }

    let asset = inspect_media_bytes(bytes, expected_extension, policy)?;
    Ok(UnifiedMediaInspection {
        asset_id: asset.asset_id,
        media_type: "image".into(),
        format: asset.format.as_str().into(),
        file_size_bytes: asset.byte_len,
        dimensions: Some(MediaDimensions {
            width: asset.width,
            height: asset.height,
        }),
        duration_secs: None,
        container_metadata: None,
        supported: true,
        rejection_reason: None,
    })
}

fn map_trust_state(trust_status: Option<&cryptolens_types::TrustStatus>) -> String {
    match trust_status {
        Some(cryptolens_types::TrustStatus::TrustedVerified) => "trusted_revocation_checked".into(),
        Some(cryptolens_types::TrustStatus::TrustedOfflineUnchecked) => {
            "trusted_offline_unchecked".into()
        }
        Some(
            cryptolens_types::TrustStatus::Untrusted
            | cryptolens_types::TrustStatus::SelfAsserted
            | cryptolens_types::TrustStatus::Unknown,
        ) => "untrusted_signer".into(),
        Some(cryptolens_types::TrustStatus::Revoked) => "revoked_signer".into(),
        Some(cryptolens_types::TrustStatus::Expired) => "expired_without_tsa".into(),
        Some(cryptolens_types::TrustStatus::NotApplicable) | None => "not_applicable".into(),
    }
}

/// Shared native verification entrypoint unifying images and short MP4 videos (`M10-T04`, `M10-T05`).
pub fn verify_media_contract(
    bytes: &[u8],
    expected_extension: Option<&str>,
    source_name: &str,
    opts: &VerifyOptions,
    cancel: &CancellationToken,
    progress: &mut dyn ProgressSink,
) -> Result<UnifiedAuditReport, EngineError> {
    check_cancelled(cancel)?;
    progress.on_progress(
        "ingestion",
        10,
        "Validating container framing and resource bounds",
    );
    let inspection = inspect_media_contract(
        bytes,
        expected_extension,
        &opts.policy_config,
        &opts.video_bounds,
    )?;

    check_cancelled(cancel)?;
    let caps = discover_native_capabilities();
    let limits = RuntimeResourceLimits::for_profile(opts.profile);
    let dim_w = inspection.dimensions.as_ref().map_or(1, |d| d.width);
    let dim_h = inspection.dimensions.as_ref().map_or(1, |d| d.height);
    let sched = schedule_execution(
        opts.profile,
        &limits,
        &SchedulerInputDescriptor {
            file_bytes: inspection.file_size_bytes,
            width_px: dim_w,
            height_px: dim_h,
            active_queue_depth: 0,
            has_spatial_reference: opts.spatial_proof_bundle.is_some(),
            allow_research_models: opts.profile == ExecutionProfile::DeepResearch,
            cancelled: cancel.is_cancelled(),
        },
        &caps,
    )?;

    let issued_epoch = 1_765_200_000_u64;
    let trust_policy = if opts.research_profile {
        TrustPolicyConfig::research_only_default(issued_epoch)
    } else {
        TrustPolicyConfig::explicit_user_default(issued_epoch)
    };
    let c2pa_opts = C2paInspectOptions {
        mode: opts.mode,
        trust_anchors_pem: opts.trust_anchors_pem.clone(),
        sidecar_manifest_bytes: opts.sidecar_manifest_bytes.clone(),
        validation_epoch: opts.validation_epoch,
        ..C2paInspectOptions::default()
    };

    let mut raw_observations = Vec::new();
    let mut incomplete_reasons: Vec<String> = sched
        .incomplete_evidence_reasons
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();

    let mut warning_tiers = WarningTiers {
        raw_observations: Vec::new(),
        benign_explanations: Vec::new(),
        conflicting_evidence: Vec::new(),
        review_worthy_findings: Vec::new(),
        verified_cryptographic_failures: Vec::new(),
    };

    let mut explicit_limitations = vec![
        "Offline mode: network egress disabled; online OCSP/CRL revocation and remote manifests remain unchecked.".into(),
    ];

    progress.on_progress(
        "provenance",
        45,
        "Verifying C2PA manifest and offline PKI trust",
    );
    check_cancelled(cancel)?;

    let (
        crypto_card,
        spatial_card,
        temporal_card,
        verdict_class,
        primary_explanation,
        requires_review,
    ) = if inspection.media_type == "video" {
        let vid = verify_video_c2pa_bytes(
            bytes,
            expected_extension.or(Some("mp4")),
            &opts.policy_config,
            &trust_policy,
            &c2pa_opts,
            &opts.video_bounds,
        )?;
        if let Some(c2pa_out) = &vid.c2pa {
            raw_observations.extend(c2pa_out.observations.clone());
        }

        let c_status = if let Some(c2pa_out) = &vid.c2pa {
            if !c2pa_out.manifest_present {
                "missing"
            } else if !vid.claim_signature_valid || !vid.bmff_hard_binding_valid {
                "invalid"
            } else if !matches!(
                vid.trust_status,
                Some(
                    cryptolens_types::TrustStatus::TrustedVerified
                        | cryptolens_types::TrustStatus::TrustedOfflineUnchecked
                )
            ) {
                "inconclusive"
            } else {
                "valid"
            }
        } else {
            "failed"
        };

        let binding_status = if !vid.bmff_hard_binding_present {
            "no_hard_binding"
        } else if vid.bmff_hard_binding_valid {
            "intact"
        } else {
            "broken"
        };

        let failed_ing = vid.c2pa.as_ref().map_or(0, |c| {
            c.provenance_graph
                .edges
                .iter()
                .filter(|e| {
                    e.validation_notes.iter().any(|n| {
                        n.to_ascii_lowercase().contains("fail")
                            || n.to_ascii_lowercase().contains("mismatch")
                    })
                })
                .count()
        });

        let c_card = CryptographicProvenanceCard {
            status: c_status.into(),
            is_cryptographic_proof: c_status == "valid",
            manifest_present: vid.c2pa.as_ref().is_some_and(|c| c.manifest_present),
            claim_signature_valid: vid.claim_signature_valid,
            trust_state: map_trust_state(vid.trust_status.as_ref()),
            content_binding_status: binding_status.into(),
            actions: vid.claimed_actions.clone(),
            ingredient_count: vid.ingredient_count,
            failed_ingredient_count: failed_ing,
            validation_codes: vid
                .c2pa
                .as_ref()
                .map(|c| c.raw_codes.clone())
                .unwrap_or_default(),
            trust_policy_id: trust_policy.trust_policy_version.clone(),
        };

        let mut t_status = "not_executed".to_string();
        let mut t_executed = false;
        let mut t_comm_status: Option<String> = None;
        let mut sampled_frames = 0_usize;
        if let (Some(bundle), Some(frames)) =
            (&opts.temporal_proof_bundle, &opts.temporal_decoded_frames)
        {
            let tv = verify_temporal_commitment(frames, bundle);
            sampled_frames = frames.len();
            t_executed = true;
            t_comm_status = Some(if tv.valid {
                "TEMPORAL_SEQUENCE_INTACT".into()
            } else {
                tv.failure_reason
                    .clone()
                    .unwrap_or_else(|| "TEMPORAL_SEQUENCE_MISMATCH".into())
            });
            t_status = if tv.valid {
                "executed_no_detection".into()
            } else if !tv.mismatched_frame_indices.is_empty()
                || tv.ordering_mismatch
                || tv.timestamp_mismatch
                || tv.root_mismatch
            {
                warning_tiers.verified_cryptographic_failures.push(format!(
                        "Temporal Merkle sequence mismatch ({} mismatched frames, ordering={}, timestamp={}).",
                        tv.mismatched_frame_indices.len(),
                        tv.ordering_mismatch,
                        tv.timestamp_mismatch
                    ));
                "authenticated_mismatch".into()
            } else {
                "inconclusive".into()
            };
        } else {
            incomplete_reasons.push(
                    "temporal_frame_decode_not_executed: Native CLI performs BMFF container + C2PA verification only (zero frames decoded; use Python/Browser WebCodecs for frame sampling).".into(),
                );
        }

        let dur_us = inspection.duration_secs.map_or(0_u64, |d| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                (d.max(0.0) * 1_000_000.0).round() as u64
            }
        });
        let unexamined = if dur_us > 0 && sampled_frames == 0 {
            vec![serde_json::json!({
                "start_us": 0,
                "end_us": dur_us,
                "status": "UNKNOWN_UNSAMPLED"
            })]
        } else {
            Vec::new()
        };

        if binding_status == "broken" || !c_card.claim_signature_valid && c_card.manifest_present {
            warning_tiers
                .verified_cryptographic_failures
                .push("C2PA MP4 BMFF signature or hard content binding failed.".into());
        } else if c_card.status == "missing" {
            warning_tiers.benign_explanations.push(
                    "No C2PA manifest found; social platforms, camera exports, or re-muxing frequently omit Content Credentials.".into(),
                );
        }

        let mut vid_notes = vid.limitations;
        if !t_executed {
            vid_notes.push(
                "Native Rust CLI verified container structure & C2PA BMFF bindings only; zero video frames were decoded or scanned for tampering.".into(),
            );
        }

        let t_card = TemporalForensicsCard {
            status: t_status,
            executed: t_executed,
            temporal_commitment_status: t_comm_status,
            sampling_strategy: if t_executed {
                Some("authenticated_temporal_merkle".into())
            } else {
                Some("container_metadata_only_no_frame_decode".into())
            },
            sampled_frames,
            frame_coverage_ratio: if t_executed { Some(1.0) } else { None },
            temporal_span_coverage_ratio: if t_executed { Some(1.0) } else { None },
            unexamined_intervals: unexamined,
            candidate_segments: Vec::new(),
            calibrated_video_score: None,
            benign_confounders: vec![
                "Static camera scenes, fade transitions, and CRF recompression can trigger statistical motion/luma review flags without tampering.".into(),
            ],
            notes: vid_notes,
        };

        let s_card = SpatialForensicsCard {
            status: "unsupported".into(),
            executed: false,
            cryptographic_tile_status: "NOT_APPLICABLE_VIDEO_CONTAINER".into(),
            localization_backend: None,
            mismatched_tile_count: None,
            total_tile_count: None,
            mismatched_coords: Vec::new(),
            has_heatmap_overlay: false,
            overlay_calibrated_probabilities: false,
            notes: vec!["Per-frame passive spatial heatmaps run in Python/Browser video decoding layer or when frames are supplied.".into()],
        };

        let (vc, expl, rev) = if !warning_tiers.verified_cryptographic_failures.is_empty() {
            (
                "cryptographic_integrity_failure".to_string(),
                "MP4 C2PA hard binding, claim signature, or temporal sequence commitment failed."
                    .to_string(),
                true,
            )
        } else if c_card.status == "valid" {
            (
                    "cryptographic_provenance_verified".to_string(),
                    "MP4 container structure and C2PA BMFF cryptographic bindings verified offline (unsampled frames not pixel-verified without temporal proof).".to_string(),
                    false,
                )
        } else if c_card.trust_state == "untrusted_signer"
            || c_card.trust_state == "revoked_signer"
            || c_card.trust_state == "expired_without_tsa"
        {
            (
                    "untrusted_signer".to_string(),
                    "MP4 signature verified mathematically, but signing credential failed trust policy.".to_string(),
                    true,
                )
        } else {
            (
                "no_cryptographic_provenance".to_string(),
                "Valid H.264/AVC MP4 container without embedded C2PA Content Credentials."
                    .to_string(),
                false,
            )
        };

        explicit_limitations.extend(t_card.notes.iter().cloned());
        (c_card, s_card, t_card, vc, expl, rev)
    } else {
        let c2pa_out = verify_c2pa_asset_bytes(
            bytes,
            expected_extension,
            &opts.policy_config,
            &trust_policy,
            &c2pa_opts,
        )?;
        raw_observations.extend(c2pa_out.observations.clone());

        let mut spatial_tile_status = "NOT_REQUESTED".to_string();
        let mut spatial_status = "not_requested".to_string();
        let mut spatial_executed = false;
        let mut mismatched_count: Option<u64> = None;
        let mut total_count: Option<u64> = None;
        let mut mismatched_coords = Vec::new();

        if let Some(sp_bundle) = &opts.spatial_proof_bundle {
            spatial_executed = true;
            progress.on_progress(
                "spatial",
                70,
                "Verifying authenticated spatial Merkle tiles",
            );
            check_cancelled(cancel)?;
            let canon =
                canonicalize_image_bytes(bytes, expected_extension, &CanonicalBounds::default())?;
            let sp_res = verify_spatial_proof(&canon, sp_bundle)?;
            total_count = Some(sp_res.total_tiles);
            mismatched_count = Some(sp_res.mismatching_tile_count);
            mismatched_coords = sp_res.mismatched_coords.clone();
            explicit_limitations.extend(sp_res.limitations.iter().cloned());

            if !sp_res.geometry_compatible {
                spatial_tile_status = "GEOMETRY_INCOMPATIBLE".into();
                spatial_status = "inconclusive".into();
            } else if sp_res.root_only_broken_unlocalizable {
                spatial_tile_status = "ROOT_ONLY_BROKEN_UNLOCALIZABLE".into();
                warning_tiers.verified_cryptographic_failures.push(
                        "Authenticated ROOT_ONLY spatial commitment mismatched candidate (region unlocalizable).".into(),
                    );
                spatial_status = "authenticated_mismatch".into();
            } else if sp_res.invalid_proof_count > 0 {
                spatial_tile_status = "PROOF_MISSING_OR_MALFORMED".into();
                spatial_status = "inconclusive".into();
            } else if sp_res.mismatching_tile_count > 0 {
                spatial_tile_status = "SPATIAL_VIOLATION_LOCALIZED".into();
                warning_tiers.verified_cryptographic_failures.push(format!(
                    "Authenticated spatial integrity check detected {} altered tiles.",
                    sp_res.mismatching_tile_count
                ));
                spatial_status = "authenticated_mismatch".into();
            } else {
                spatial_tile_status =
                    if matches!(sp_res.proof_mode, cryptolens_spatial::ProofMode::RootOnly) {
                        "ROOT_ONLY_INTACT".into()
                    } else {
                        "ALL_TILES_INTACT".into()
                    };
                spatial_status = "executed_no_detection".into();
            }
        }

        let rep = reconcile_v2(&raw_observations, &opts.policy_config)?;
        for disc in &rep.discrepancies {
            if let Ok(v) = serde_json::to_value(disc) {
                warning_tiers.conflicting_evidence.push(v);
            }
        }

        let sig_math_valid = c2pa_out.manifest_present
            && c2pa_out
                .success_codes
                .iter()
                .any(|c| c == "claimSignature.validated")
            && !c2pa_out
                .failure_codes
                .iter()
                .any(|c| c.starts_with("claimSignature."));
        let hard_binding_ok = c2pa_out.manifest_present
            && c2pa_out
                .success_codes
                .iter()
                .any(|c| c == "assertion.dataHash.match" || c == "assertion.bmffHash.match")
            && !c2pa_out
                .failure_codes
                .iter()
                .any(|c| c.contains("Hash.mismatch") || c == "claim.hardBindings.missing");
        let trust_resolved = c2pa_out
            .trust_assessment
            .as_ref()
            .map(|ta| ta.resolved_trust_status);

        let c_status = if !c2pa_out.manifest_present {
            "missing"
        } else if sig_math_valid && hard_binding_ok {
            if matches!(
                trust_resolved,
                Some(
                    cryptolens_types::TrustStatus::TrustedVerified
                        | cryptolens_types::TrustStatus::TrustedOfflineUnchecked
                )
            ) {
                "valid"
            } else {
                "inconclusive"
            }
        } else {
            warning_tiers
                .verified_cryptographic_failures
                .push("C2PA active manifest signature or hard binding digest failed.".into());
            "invalid"
        };

        if c_status == "missing" {
            warning_tiers.benign_explanations.push(
                    "Image lacks embedded C2PA Content Credentials; most camera roll uploads, screenshots, and web exports lack manifests without tampering.".into(),
                );
        }

        let actions: Vec<String> = c2pa_out
            .provenance_graph
            .nodes
            .values()
            .flat_map(|n| n.declared_actions.iter().cloned())
            .collect();
        let failed_ing = c2pa_out
            .provenance_graph
            .edges
            .iter()
            .filter(|e| {
                e.validation_notes.iter().any(|n| {
                    n.to_ascii_lowercase().contains("fail")
                        || n.to_ascii_lowercase().contains("mismatch")
                })
            })
            .count();

        let c_card = CryptographicProvenanceCard {
            status: c_status.into(),
            is_cryptographic_proof: c_status == "valid",
            manifest_present: c2pa_out.manifest_present,
            claim_signature_valid: sig_math_valid,
            trust_state: map_trust_state(trust_resolved.as_ref()),
            content_binding_status: if !c2pa_out.manifest_present {
                "not_applicable".into()
            } else if hard_binding_ok {
                "intact".into()
            } else {
                "broken".into()
            },
            actions,
            ingredient_count: c2pa_out.provenance_graph.nodes.len(),
            failed_ingredient_count: failed_ing,
            validation_codes: c2pa_out.raw_codes.clone(),
            trust_policy_id: trust_policy.trust_policy_version.clone(),
        };

        let s_card = SpatialForensicsCard {
            status: spatial_status,
            executed: spatial_executed,
            cryptographic_tile_status: spatial_tile_status,
            localization_backend: if opts.spatial_proof_bundle.is_some() {
                Some("cryptolens_spatial_merkle_v1".into())
            } else {
                None
            },
            mismatched_tile_count: mismatched_count.map(|n| {
                #[allow(clippy::cast_possible_truncation)]
                {
                    n.min(u64::from(u32::MAX)) as u32
                }
            }),
            total_tile_count: total_count,
            mismatched_coords,
            has_heatmap_overlay: opts.spatial_proof_bundle.is_some(),
            overlay_calibrated_probabilities: false,
            notes: if opts.spatial_proof_bundle.is_none() {
                vec!["Spatial Merkle check was not requested (no spatial proof supplied), and native Rust CLI does not execute passive neural localization.".into()]
            } else {
                vec!["Cryptographic tile verification compared candidate pixels against signed reference commitment.".into()]
            },
        };

        let t_card = TemporalForensicsCard {
            status: "unsupported".into(),
            executed: false,
            temporal_commitment_status: None,
            sampling_strategy: None,
            sampled_frames: 0,
            frame_coverage_ratio: None,
            temporal_span_coverage_ratio: None,
            unexamined_intervals: Vec::new(),
            candidate_segments: Vec::new(),
            calibrated_video_score: None,
            benign_confounders: Vec::new(),
            notes: vec![
                "Static image asset; temporal video pipeline unsupported for single images.".into(),
            ],
        };

        let (vc, expl, rev) = if !warning_tiers.verified_cryptographic_failures.is_empty() {
            (
                    "cryptographic_integrity_failure".to_string(),
                    "Cryptographic C2PA hard binding, signature, or authenticated spatial Merkle check failed.".to_string(),
                    true,
                )
        } else if c_card.status == "valid" {
            (
                "cryptographic_provenance_verified".to_string(),
                "C2PA signature, hard content binding, and local trust policy succeeded offline."
                    .to_string(),
                false,
            )
        } else if matches!(
            c_card.trust_state.as_str(),
            "untrusted_signer" | "revoked_signer" | "expired_without_tsa"
        ) {
            (
                    "untrusted_signer".to_string(),
                    "C2PA signature is mathematically valid over the asset, but signer credential failed configured trust policy.".to_string(),
                    true,
                )
        } else {
            (
                "no_cryptographic_provenance".to_string(),
                "Valid image container without embedded C2PA Content Credentials.".to_string(),
                false,
            )
        };
        (c_card, s_card, t_card, vc, expl, rev)
    };

    warning_tiers.raw_observations = raw_observations
        .iter()
        .map(|o| {
            format!(
                "{}: {:?} (trust={:?})",
                o.claim_type, o.verification_status, o.trust_status
            )
        })
        .collect();

    progress.on_progress("finalize", 100, "Constructing unified audit report");

    let short_hash = inspection
        .asset_id
        .trim_start_matches("sha256:")
        .chars()
        .take(12)
        .collect::<String>();

    let mut format_str = inspection.format.clone();
    if format_str == "jpg" {
        format_str = "jpeg".into();
    }

    let media_meta = inspection.container_metadata;

    let actual_backend = if inspection.media_type == "video" {
        if temporal_card.executed {
            "native_cpu_bmff_c2pa_temporal"
        } else {
            "native_cpu_container_c2pa_only"
        }
    } else {
        "native_cpu"
    };
    if inspection.media_type != "unsupported" {
        incomplete_reasons.push(
            "proactive_watermarks_not_executed: Native CLI does not execute ONNX TrustMark Q decoding; run Python or Browser Worker for watermark recovery.".into(),
        );
        if inspection.media_type == "image" && !spatial_card.executed {
            incomplete_reasons.push(
                "passive_localization_not_executed: Native CLI does not run pixel-level passive localization (use Python or Browser Worker).".into(),
            );
        }
    }

    Ok(UnifiedAuditReport {
        schema_version: PUBLIC_AUDIT_SCHEMA_VERSION.into(),
        report_id: format!("report-{short_hash}"),
        generated_at: Utc::now().to_rfc3339(),
        redacted: opts.redact_mode == RedactMode::ShareableDefault,
        engine: EngineSection::from(RuntimeVersionInfo::default()),
        media: MediaSection {
            asset_id: inspection.asset_id,
            media_type: inspection.media_type,
            format: format_str,
            file_size_bytes: inspection.file_size_bytes,
            dimensions: inspection.dimensions,
            duration_secs: inspection.duration_secs,
            source_label: sanitize_source_label(source_name, opts.redact_mode),
            container_metadata: media_meta,
        },
        execution: ExecutionSection {
            profile: opts.profile.as_str().into(),
            mode: mode_string(opts.mode),
            network_egress_allowed: false,
            actual_backend: actual_backend.into(),
            cancelled: false,
            resource_limits: serde_json::to_value(&limits).unwrap_or_default(),
            incomplete_or_unsupported: incomplete_reasons,
            capability_records: caps,
        },
        cryptographic_provenance: crypto_card,
        proactive_watermarks: ProactiveWatermarkCard {
            status: "not_executed".into(),
            executed: false,
            advisory_only: true,
            recovered_locator: None,
            bound_to_signed_manifest: false,
            backend: None,
            bit_error_rate: None,
            notes: vec![
                "Watermark recovery was NOT executed in native CLI (no ONNX runtime loaded); absence of a watermark signal does not imply absence of an embedded watermark.".into(),
            ],
        },
        spatial_forensics: spatial_card,
        temporal_forensics: temporal_card,
        warning_tiers,
        summary: AuditSummary {
            verdict_class,
            primary_explanation,
            requires_human_review: requires_review,
            epistemic_disclosures: default_epistemic_disclosures(),
            explicit_limitations,
        },
        raw_observations,
    })
}

#[must_use]
pub fn sha256_file_bytes(bytes: &[u8]) -> String {
    sha256_prefixed(bytes)
}
