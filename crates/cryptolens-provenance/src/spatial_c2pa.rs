use crate::c2pa_adapter::build_c2pa_context;
use crate::{
    verify_c2pa_asset_bytes, C2paInspectOptions, C2paVerificationOutput, MediaFormat,
    C2PA_SDK_VERSION,
};
use c2pa::{create_signer, Builder, Context, Reader, Settings, SigningAlg};
use cryptolens_policy::{reconcile, TrustPolicyConfig};
use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, verify_spatial_proof, CanonicalBounds, ProofMode,
    SpatialCommitment, SpatialProofBundle, SpatialVerificationMap,
};
use cryptolens_types::{
    canonical_json_string, sha256_prefixed, CalibrationInfo, CryptolensError, EvidenceClass,
    EvidenceRecord, ExecutionEnvironment, PolicyConfig, SpatialReferenceMode, SubjectRegion,
    SubjectScope, TrustStatus, VerificationReport, VerificationStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Cursor;

pub const SPATIAL_ASSERTION_LABEL: &str = "org.cryptolens.spatial.commitment.v1";
pub const SPATIAL_ASSERTION_BASE_LABEL: &str = "org.cryptolens.spatial.commitment";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSpatialAssertion {
    pub commitment: SpatialCommitment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_bundle_digest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded_leaf_hashes: Option<Vec<String>>,
}

pub struct SpatialSigningInput<'a> {
    pub source_bytes: &'a [u8],
    pub format: MediaFormat,
    pub claim_generator: &'a str,
    pub digital_source_type_uri: &'a str,
    pub cert_chain_pem: &'a [u8],
    pub private_key_pem: &'a [u8],
    pub tile_w: u32,
    pub tile_h: u32,
    pub embed_leaves: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateVsReferenceOutcome {
    pub candidate_c2pa: C2paVerificationOutput,
    pub reference_c2pa: C2paVerificationOutput,
    pub signed_spatial_assertion: Option<SignedSpatialAssertion>,
    pub spatial_map: Option<SpatialVerificationMap>,
    pub combined_report: VerificationReport,
}

/// Computes canonical pixel commitment cleanly BEFORE embedding C2PA JUMBF metadata, preventing
/// circular hash dependencies between `c2pa.hash.data` and pixel-grid commitments (`M03-T08`).
pub fn sign_research_asset_with_spatial_commitment(
    req: &SpatialSigningInput<'_>,
    bounds: &CanonicalBounds,
) -> Result<(Vec<u8>, SpatialProofBundle), CryptolensError> {
    let ext = Some(req.format.as_str());
    let canonical = canonicalize_image_bytes(req.source_bytes, ext, bounds)?;
    let reference_id = sha256_prefixed(&canonical.pixels);
    let (comm, leaves) = build_commitment(&canonical, &reference_id, req.tile_w, req.tile_h)?;

    let full_bundle = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".to_string(),
        commitment: comm.clone(),
        proof_mode: ProofMode::FullAuthenticatedLeaves,
        leaf_hashes: Some(leaves.clone()),
        selective_proofs: None,
    };
    let canonical_bundle_str = canonical_json_string(&full_bundle)?;
    let bundle_digest = sha256_prefixed(canonical_bundle_str.as_bytes());

    let assertion_payload = SignedSpatialAssertion {
        commitment: comm,
        proof_bundle_digest_sha256: Some(bundle_digest),
        embedded_leaf_hashes: if req.embed_leaves { Some(leaves) } else { None },
    };

    let settings = Settings::new()
        .with_json(
            r#"{
                "version": 1,
                "verify": {
                    "verify_after_sign": false,
                    "ocsp_fetch": false,
                    "remote_manifest_fetch": false
                }
            }"#,
        )
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;
    let ctx = Context::new()
        .with_settings(settings)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    let manifest_json = serde_json::json!({
        "claim_generator_info": [{
            "name": req.claim_generator,
            "version": "0.3.0-research"
        }],
        "assertions": [
            {
                "label": "c2pa.actions.v2",
                "data": {
                    "actions": [{
                        "action": "c2pa.created",
                        "digitalSourceType": req.digital_source_type_uri,
                        "description": "CRYPTOLENS M03 research-only spatial reference commitment"
                    }]
                }
            },
            {
                "label": SPATIAL_ASSERTION_LABEL,
                "data": assertion_payload
            }
        ]
    });

    let manifest_str = serde_json::to_string(&manifest_json)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
    let mut builder = Builder::from_context(ctx)
        .with_definition(&manifest_str)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    let signer = create_signer::from_keys(
        req.cert_chain_pem,
        req.private_key_pem,
        SigningAlg::Es256,
        None,
    )
    .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    let mut src_cursor = Cursor::new(req.source_bytes);
    let mut dst_vec = Vec::new();
    let mut dst_cursor = Cursor::new(&mut dst_vec);
    builder
        .sign(
            signer.as_ref(),
            req.format.c2pa_format(),
            &mut src_cursor,
            &mut dst_cursor,
        )
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    Ok((dst_vec, full_bundle))
}

/// Extracts and validates the typed `org.cryptolens.spatial.commitment.v1` assertion from an asset's active manifest.
pub fn extract_signed_spatial_assertion(
    asset_bytes: &[u8],
    format: MediaFormat,
    options: &C2paInspectOptions,
) -> Result<Option<SignedSpatialAssertion>, CryptolensError> {
    let ctx = build_c2pa_context(options)?;
    let mut cursor = Cursor::new(asset_bytes);
    let reader = Reader::from_context(ctx)
        .with_stream(format.c2pa_format(), &mut cursor)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;
    let Some(active) = reader.active_manifest() else {
        return Ok(None);
    };
    for assertion in active.assertions() {
        let lbl = assertion.label();
        if lbl == SPATIAL_ASSERTION_LABEL || lbl == SPATIAL_ASSERTION_BASE_LABEL {
            let val: serde_json::Value = assertion
                .to_assertion()
                .map_err(|e| CryptolensError::C2paError(e.to_string()))?;
            let parsed: SignedSpatialAssertion = serde_json::from_value(val)
                .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn verify_candidate_against_c2pa_reference(
    candidate_bytes: &[u8],
    candidate_ext: Option<&str>,
    reference_bytes: &[u8],
    reference_ext: Option<&str>,
    detached_proof: Option<&SpatialProofBundle>,
    policy: &PolicyConfig,
    trust_policy: &TrustPolicyConfig,
    options: &C2paInspectOptions,
    bounds: &CanonicalBounds,
) -> Result<CandidateVsReferenceOutcome, CryptolensError> {
    let cand_c2pa = verify_c2pa_asset_bytes(
        candidate_bytes,
        candidate_ext,
        policy,
        trust_policy,
        options,
    )?;
    let ref_c2pa = verify_c2pa_asset_bytes(
        reference_bytes,
        reference_ext,
        policy,
        trust_policy,
        options,
    )?;

    let extracted = extract_signed_spatial_assertion(reference_bytes, ref_c2pa.format, options)?;

    let cand_env = ExecutionEnvironment::new(
        options.mode,
        false,
        format!("rust-spatial-c2pa-{C2PA_SDK_VERSION}"),
    )?;
    let mut observations: Vec<EvidenceRecord> = cand_c2pa.observations.clone();
    let mut spatial_hashes = BTreeMap::new();
    spatial_hashes.insert("candidate_asset".to_string(), cand_c2pa.asset_id.clone());
    spatial_hashes.insert("reference_asset".to_string(), ref_c2pa.asset_id.clone());

    let ref_sig_intact = ref_c2pa.report.axes.provenance_status == "VERIFIED_BINDING";
    let ref_trust_status = ref_c2pa
        .trust_assessment
        .as_ref()
        .map_or(TrustStatus::Untrusted, |t| t.resolved_trust_status);

    let mut spatial_map_out: Option<SpatialVerificationMap> = None;

    if let Some(ref assertion) = extracted {
        spatial_hashes.insert(
            "reference_merkle_root".to_string(),
            assertion.commitment.merkle_root.clone(),
        );

        let selected_bundle: Option<SpatialProofBundle> = if !ref_sig_intact {
            // Reference asset itself failed C2PA cryptographic binding/signature: do NOT verify spatial proof as trusted
            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("spatial-reference-invalid")
                    .evidence_source(format!("cryptolens-spatial-c2pa-{C2PA_SDK_VERSION}"))
                    .evidence_class(EvidenceClass::SpatialIntegrityProof)
                    .claim_type("spatial.merkle_reference")
                    .asset_id(&cand_c2pa.asset_id)
                    .subject_region(SubjectRegion::whole_asset())
                    .verification_status(VerificationStatus::Failed)
                    .trust_status(ref_trust_status)
                    .observed_at("2026-12-09T12:00:00Z")
                    .algorithm_version("cryptolens.spatial.merkle.v1")
                    .failure_reason(Some("Reference asset C2PA binding or claim signature invalid.".into()))
                    .supporting_artifact_hashes(spatial_hashes.clone())
                    .policy_version(&policy.policy_version)
                    .execution_environment(cand_env.clone())
                    .limitations(vec![
                        "Spatial proof rejected because authenticated reference C2PA signature failed verification.".into(),
                    ])
                    .build()?,
            );
            None
        } else if let Some(supplied) = detached_proof {
            let mut mismatch_reason: Option<String> = None;
            if supplied.commitment != assertion.commitment {
                mismatch_reason = Some("Detached spatial proof commitment does not match C2PA-signed spatial assertion commitment.".into());
            } else if supplied.proof_mode == ProofMode::FullAuthenticatedLeaves {
                if let Some(expected_digest) = &assertion.proof_bundle_digest_sha256 {
                    let s = canonical_json_string(supplied)?;
                    let actual_digest = sha256_prefixed(s.as_bytes());
                    if &actual_digest != expected_digest {
                        mismatch_reason = Some(format!(
                            "Detached proof digest {actual_digest} mismatches signed proof_bundle_digest_sha256 {expected_digest}."
                        ));
                    }
                }
            }
            if let Some(reason) = mismatch_reason {
                observations.push(
                    EvidenceRecord::builder()
                        .evidence_id("spatial-sidecar-substitution")
                        .evidence_source("cryptolens-spatial")
                        .evidence_class(EvidenceClass::SpatialIntegrityProof)
                        .claim_type("spatial.merkle_proof")
                        .asset_id(&cand_c2pa.asset_id)
                        .subject_region(SubjectRegion::whole_asset())
                        .verification_status(VerificationStatus::Failed)
                        .trust_status(ref_trust_status)
                        .observed_at("2026-12-09T12:00:00Z")
                        .algorithm_version("cryptolens.spatial.merkle.v1")
                        .failure_reason(Some(reason))
                        .supporting_artifact_hashes(spatial_hashes.clone())
                        .policy_version(&policy.policy_version)
                        .execution_environment(cand_env.clone())
                        .limitations(vec![
                            "Rejected mismatched or attacker-substituted detached spatial proof sidecar.".into(),
                        ])
                        .build()?,
                );
                None
            } else {
                Some(supplied.clone())
            }
        } else if let Some(ref leaves) = assertion.embedded_leaf_hashes {
            Some(SpatialProofBundle {
                schema_version: "cryptolens.spatial_proof.v1".to_string(),
                commitment: assertion.commitment.clone(),
                proof_mode: ProofMode::FullAuthenticatedLeaves,
                leaf_hashes: Some(leaves.clone()),
                selective_proofs: None,
            })
        } else {
            Some(SpatialProofBundle {
                schema_version: "cryptolens.spatial_proof.v1".to_string(),
                commitment: assertion.commitment.clone(),
                proof_mode: ProofMode::RootOnly,
                leaf_hashes: None,
                selective_proofs: None,
            })
        };

        if let Some(bundle) = selected_bundle {
            let cand_canon = canonicalize_image_bytes(candidate_bytes, candidate_ext, bounds)?;
            let map = verify_spatial_proof(&cand_canon, &bundle)?;

            let mut attrs = BTreeMap::new();
            attrs.insert(
                "spatial_coverage".into(),
                serde_json::json!(map.spatial_coverage),
            );
            attrs.insert(
                "authenticated_tile_count".into(),
                serde_json::json!(map.authenticated_tile_count),
            );
            attrs.insert(
                "mismatching_tile_count".into(),
                serde_json::json!(map.mismatching_tile_count),
            );
            attrs.insert(
                "invalid_proof_count".into(),
                serde_json::json!(map.invalid_proof_count),
            );
            attrs.insert(
                "unknown_tile_count".into(),
                serde_json::json!(map.unknown_tile_count),
            );
            attrs.insert(
                "geometry_compatible".into(),
                serde_json::json!(map.geometry_compatible),
            );

            let (vstat, sregion) = if !map.geometry_compatible {
                (
                    VerificationStatus::Unsupported,
                    SubjectRegion {
                        scope: SubjectScope::WholeAsset,
                        tile_coords: None,
                        reference_mode: Some(match bundle.proof_mode {
                            ProofMode::RootOnly => SpatialReferenceMode::RootOnly,
                            ProofMode::FullAuthenticatedLeaves => SpatialReferenceMode::FullLeaves,
                            ProofMode::SelectiveAuthenticatedProofs => {
                                SpatialReferenceMode::SubsetProofs
                            }
                        }),
                        detail: Some(
                            "Incompatible candidate/reference dimensions or canonical profile."
                                .into(),
                        ),
                    },
                )
            } else if map.root_only_broken_unlocalizable {
                (
                    VerificationStatus::Invalid,
                    SubjectRegion {
                        scope: SubjectScope::WholeAsset,
                        tile_coords: None,
                        reference_mode: Some(SpatialReferenceMode::RootOnly),
                        detail: Some("ROOT_ONLY commitment mismatch; unlocalizable.".into()),
                    },
                )
            } else if map.invalid_proof_count > 0 && map.mismatching_tile_count == 0 {
                (
                    VerificationStatus::Failed,
                    SubjectRegion {
                        scope: SubjectScope::TileSet,
                        tile_coords: None,
                        reference_mode: Some(match bundle.proof_mode {
                            ProofMode::RootOnly => SpatialReferenceMode::RootOnly,
                            ProofMode::FullAuthenticatedLeaves => SpatialReferenceMode::FullLeaves,
                            ProofMode::SelectiveAuthenticatedProofs => {
                                SpatialReferenceMode::SubsetProofs
                            }
                        }),
                        detail: Some("Spatial inclusion proof failed root authentication.".into()),
                    },
                )
            } else if map.mismatching_tile_count > 0 {
                (
                    VerificationStatus::Invalid,
                    SubjectRegion {
                        scope: SubjectScope::TileSet,
                        tile_coords: Some(map.mismatched_coords.clone()),
                        reference_mode: Some(match bundle.proof_mode {
                            ProofMode::RootOnly => SpatialReferenceMode::RootOnly,
                            ProofMode::FullAuthenticatedLeaves => SpatialReferenceMode::FullLeaves,
                            ProofMode::SelectiveAuthenticatedProofs => {
                                SpatialReferenceMode::SubsetProofs
                            }
                        }),
                        detail: None,
                    },
                )
            } else {
                (
                    VerificationStatus::Valid,
                    SubjectRegion {
                        scope: if bundle.proof_mode == ProofMode::RootOnly {
                            SubjectScope::WholeAsset
                        } else {
                            SubjectScope::TileSet
                        },
                        tile_coords: None,
                        reference_mode: Some(match bundle.proof_mode {
                            ProofMode::RootOnly => SpatialReferenceMode::RootOnly,
                            ProofMode::FullAuthenticatedLeaves => SpatialReferenceMode::FullLeaves,
                            ProofMode::SelectiveAuthenticatedProofs => {
                                SpatialReferenceMode::SubsetProofs
                            }
                        }),
                        detail: None,
                    },
                )
            };

            let mut lims = map.limitations.clone();
            if ref_c2pa
                .trust_assessment
                .as_ref()
                .is_some_and(|t| !t.production_trusted)
            {
                lims.push(
                    "Spatial reference commitment came from non-production research PKI anchor."
                        .into(),
                );
            }

            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("spatial-merkle-check")
                    .evidence_source("cryptolens-spatial")
                    .evidence_class(EvidenceClass::SpatialIntegrityProof)
                    .claim_type("spatial.merkle_proof")
                    .asset_id(&cand_c2pa.asset_id)
                    .subject_region(sregion)
                    .verification_status(vstat)
                    .trust_status(ref_trust_status)
                    .observed_at("2026-12-09T12:00:00Z")
                    .algorithm_version("cryptolens.spatial.merkle.v1")
                    .calibration(Some(CalibrationInfo::deterministic()))
                    .failure_reason(
                        if vstat == VerificationStatus::Invalid
                            || vstat == VerificationStatus::Failed
                        {
                            Some(format!(
                                "mismatched_tiles={}, invalid_proofs={}",
                                map.mismatching_tile_count, map.invalid_proof_count
                            ))
                        } else {
                            None
                        },
                    )
                    .supporting_artifact_hashes(spatial_hashes)
                    .policy_version(&policy.policy_version)
                    .execution_environment(cand_env)
                    .attributes(attrs)
                    .limitations(lims)
                    .build()?,
            );

            spatial_map_out = Some(map);
        }
    } else {
        observations.push(
            EvidenceRecord::builder()
                .evidence_id("spatial-reference-absent")
                .evidence_source("cryptolens-spatial")
                .evidence_class(EvidenceClass::SpatialIntegrityProof)
                .claim_type("spatial.merkle_reference")
                .asset_id(&cand_c2pa.asset_id)
                .subject_region(SubjectRegion::whole_asset())
                .verification_status(VerificationStatus::Absent)
                .trust_status(TrustStatus::NotApplicable)
                .observed_at("2026-12-09T12:00:00Z")
                .algorithm_version("cryptolens.spatial.merkle.v1")
                .supporting_artifact_hashes(spatial_hashes)
                .policy_version(&policy.policy_version)
                .execution_environment(cand_env)
                .limitations(vec![
                    "Reference asset contained no org.cryptolens.spatial.commitment.v1 assertion."
                        .into(),
                ])
                .build()?,
        );
    }

    let combined_report = reconcile(&observations, policy)?;
    Ok(CandidateVsReferenceOutcome {
        candidate_c2pa: cand_c2pa,
        reference_c2pa: ref_c2pa,
        signed_spatial_assertion: extracted,
        spatial_map: spatial_map_out,
        combined_report,
    })
}
