use crate::graph::build_provenance_graph;
use crate::ingestion::{inspect_media_bytes, MediaFormat};
use crate::status_map::map_validation_code;
use c2pa::{Context, Error as C2paSdkError, Reader, Settings};
use cryptolens_policy::{
    evaluate_trust_assessment, reconcile, RevocationStatus, TimestampStatus, TrustAssessment,
    TrustInputs, TrustPolicyConfig, TrustProfile,
};
use cryptolens_types::{
    CalibrationInfo, CryptolensError, EvidenceClass, EvidenceRecord, ExecutionEnvironment,
    ExecutionMode, PolicyConfig, ProvenanceGraph, SubjectRegion, TrustStatus, VerificationReport,
    VerificationStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Cursor;

pub const C2PA_SDK_VERSION: &str = "0.92.5";

#[derive(Debug, Clone)]
pub struct C2paInspectOptions {
    pub mode: ExecutionMode,
    pub trust_anchors_pem: Option<String>,
    pub allowed_ekus: Vec<String>,
    pub max_graph_depth: usize,
    pub max_graph_nodes: usize,
    pub sidecar_manifest_bytes: Option<Vec<u8>>,
    pub validation_epoch: Option<u64>,
}

impl Default for C2paInspectOptions {
    fn default() -> Self {
        Self {
            mode: ExecutionMode::OfflineStrict,
            trust_anchors_pem: None,
            allowed_ekus: vec![
                "1.3.6.1.5.5.7.3.4".to_string(),
                "1.3.6.1.5.5.7.3.36".to_string(),
            ],
            max_graph_depth: 16,
            max_graph_nodes: 128,
            sidecar_manifest_bytes: None,
            validation_epoch: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct C2paVerificationOutput {
    pub asset_id: String,
    pub format: MediaFormat,
    pub width: u32,
    pub height: u32,
    pub byte_len: usize,
    pub manifest_present: bool,
    pub active_manifest_label: Option<String>,
    pub claim_generator: Option<String>,
    pub sdk_validation_state: Option<String>,
    pub raw_codes: Vec<String>,
    pub success_codes: Vec<String>,
    pub informational_codes: Vec<String>,
    pub failure_codes: Vec<String>,
    pub unknown_codes: Vec<String>,
    pub trust_assessment: Option<TrustAssessment>,
    pub provenance_graph: ProvenanceGraph,
    pub observations: Vec<EvidenceRecord>,
    pub report: VerificationReport,
    pub warnings: Vec<String>,
}

pub(crate) fn build_c2pa_context(options: &C2paInspectOptions) -> Result<Context, CryptolensError> {
    if options.mode != ExecutionMode::OnlineAuthorized {
        // Explicit fail-closed offline configuration: OCSP and remote manifests strictly disabled.
    }
    let eku_list = if options.allowed_ekus.is_empty() {
        "1.3.6.1.5.5.7.3.4".to_string()
    } else {
        options.allowed_ekus.join("\n")
    };

    let trust_cfg = if let Some(pem) = &options.trust_anchors_pem {
        serde_json::json!({
            "user_anchors": pem,
            "trust_config": eku_list,
        })
    } else {
        serde_json::json!({
            "trust_config": eku_list,
        })
    };

    let cfg = serde_json::json!({
        "version": 1,
        "verify": {
            "verify_after_reading": true,
            "verify_after_sign": true,
            "verify_trust": true,
            "ocsp_fetch": false,
            "remote_manifest_fetch": false,
        },
        "trust": trust_cfg,
    });

    let json_str = serde_json::to_string(&cfg)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
    let settings = Settings::new()
        .with_json(&json_str)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;
    Context::new()
        .with_settings(settings)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))
}

#[allow(clippy::too_many_lines)]
pub fn verify_c2pa_asset_bytes(
    bytes: &[u8],
    expected_extension: Option<&str>,
    policy: &PolicyConfig,
    trust_policy: &TrustPolicyConfig,
    options: &C2paInspectOptions,
) -> Result<C2paVerificationOutput, CryptolensError> {
    policy.validate()?;
    trust_policy.validate()?;
    if policy.mode == ExecutionMode::OfflineStrict
        && options.mode == ExecutionMode::OnlineAuthorized
    {
        return Err(CryptolensError::PolicyViolation(
            "offline_strict policy forbids online_authorized C2PA options".into(),
        ));
    }

    let env = ExecutionEnvironment::new(
        options.mode,
        options.mode == ExecutionMode::OnlineAuthorized,
        format!("rust-c2pa-{C2PA_SDK_VERSION}"),
    )?;

    let ingested = inspect_media_bytes(bytes, expected_extension, policy)?;
    let observed_at = "2026-12-08T12:00:00Z".to_string();

    let mut base_hashes = BTreeMap::new();
    base_hashes.insert("analyzed_input".to_string(), ingested.asset_id.clone());

    let mut observations: Vec<EvidenceRecord> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if ingested.degraded_dimension_warning {
        warnings.push(format!(
            "Asset resolution {}x{} is below policy min_image_dimension_px={}",
            ingested.width, ingested.height, policy.min_image_dimension_px
        ));
        observations.push(
            EvidenceRecord::builder()
                .evidence_id("op-degraded-dim")
                .evidence_source("cryptolens-ingestion")
                .evidence_class(EvidenceClass::OperationalState)
                .claim_type("media.dimension_bounds")
                .asset_id(&ingested.asset_id)
                .subject_region(SubjectRegion::whole_asset())
                .verification_status(VerificationStatus::Indeterminate)
                .trust_status(TrustStatus::NotApplicable)
                .observed_at(&observed_at)
                .algorithm_version("bounds-v1")
                .supporting_artifact_hashes(base_hashes.clone())
                .policy_version(&policy.policy_version)
                .execution_environment(env.clone())
                .limitations(vec!["Asset below minimum resolution threshold.".to_string()])
                .build()?,
        );
    }

    let ctx = build_c2pa_context(options)?;
    let mut cursor = Cursor::new(bytes);
    let reader_res = if let Some(sidecar) = &options.sidecar_manifest_bytes {
        Reader::from_context(ctx).with_manifest_data_and_stream(
            sidecar,
            ingested.format.c2pa_format(),
            &mut cursor,
        )
    } else {
        Reader::from_context(ctx).with_stream(ingested.format.c2pa_format(), &mut cursor)
    };

    match reader_res {
        Err(C2paSdkError::JumbfNotFound) => {
            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("c2pa-manifest-absent")
                    .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                    .evidence_class(EvidenceClass::CryptographicFact)
                    .claim_type("c2pa.manifest_presence")
                    .asset_id(&ingested.asset_id)
                    .subject_region(SubjectRegion::whole_asset())
                    .verification_status(VerificationStatus::Absent)
                    .trust_status(TrustStatus::NotApplicable)
                    .observed_at(&observed_at)
                    .algorithm_version(C2PA_SDK_VERSION)
                    .calibration(Some(CalibrationInfo::deterministic()))
                    .supporting_artifact_hashes(base_hashes)
                    .policy_version(&policy.policy_version)
                    .execution_environment(env)
                    .limitations(vec![
                        "No embedded C2PA JUMBF manifest was present; absence alone does not prove tampering or prior stripping."
                            .to_string(),
                    ])
                    .build()?,
            );

            let report = reconcile(&observations, policy)?;
            Ok(C2paVerificationOutput {
                asset_id: ingested.asset_id,
                format: ingested.format,
                width: ingested.width,
                height: ingested.height,
                byte_len: ingested.byte_len,
                manifest_present: false,
                active_manifest_label: None,
                claim_generator: None,
                sdk_validation_state: None,
                raw_codes: Vec::new(),
                success_codes: Vec::new(),
                informational_codes: Vec::new(),
                failure_codes: Vec::new(),
                unknown_codes: Vec::new(),
                trust_assessment: None,
                provenance_graph: ProvenanceGraph {
                    active_manifest_label: None,
                    max_depth_limit: options.max_graph_depth,
                    max_nodes_limit: options.max_graph_nodes,
                    truncated: false,
                    cycle_detected: false,
                    nodes: BTreeMap::new(),
                    edges: Vec::new(),
                    limitations: vec!["No C2PA manifest store found.".to_string()],
                },
                observations,
                report,
                warnings,
            })
        }
        Err(C2paSdkError::RemoteManifestUrl(url)) | Err(C2paSdkError::RemoteManifestFetch(url)) => {
            warnings.push(format!(
                "Remote manifest fetch skipped offline for URI reference ({url})."
            ));
            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("c2pa-manifest-remote-unavailable")
                    .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                    .evidence_class(EvidenceClass::CryptographicFact)
                    .claim_type("c2pa.remote_manifest")
                    .asset_id(&ingested.asset_id)
                    .subject_region(SubjectRegion::metadata_box("remote_manifest_ref"))
                    .verification_status(VerificationStatus::Unavailable)
                    .trust_status(TrustStatus::NotApplicable)
                    .observed_at(&observed_at)
                    .algorithm_version(C2PA_SDK_VERSION)
                    .failure_reason(Some("manifest.inaccessible (remote fetch disabled offline)".into()))
                    .supporting_artifact_hashes(base_hashes)
                    .policy_version(&policy.policy_version)
                    .execution_environment(env)
                    .limitations(vec![
                        "Asset references a remote C2PA manifest; offline policy forbids fetching external URIs."
                            .to_string(),
                    ])
                    .build()?,
            );

            let report = reconcile(&observations, policy)?;
            Ok(C2paVerificationOutput {
                asset_id: ingested.asset_id,
                format: ingested.format,
                width: ingested.width,
                height: ingested.height,
                byte_len: ingested.byte_len,
                manifest_present: false,
                active_manifest_label: None,
                claim_generator: None,
                sdk_validation_state: None,
                raw_codes: vec!["manifest.inaccessible".to_string()],
                success_codes: Vec::new(),
                informational_codes: Vec::new(),
                failure_codes: vec!["manifest.inaccessible".to_string()],
                unknown_codes: Vec::new(),
                trust_assessment: None,
                provenance_graph: ProvenanceGraph {
                    active_manifest_label: None,
                    max_depth_limit: options.max_graph_depth,
                    max_nodes_limit: options.max_graph_nodes,
                    truncated: false,
                    cycle_detected: false,
                    nodes: BTreeMap::new(),
                    edges: Vec::new(),
                    limitations: vec!["Remote manifest unreachable in offline mode.".to_string()],
                },
                observations,
                report,
                warnings,
            })
        }
        Err(C2paSdkError::CoseSignatureAlgorithmNotSupported) => {
            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("c2pa-alg-unsupported")
                    .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                    .evidence_class(EvidenceClass::CryptographicFact)
                    .claim_type("c2pa.algorithm_support")
                    .asset_id(&ingested.asset_id)
                    .subject_region(SubjectRegion::metadata_box("c2pa.signature"))
                    .verification_status(VerificationStatus::Unsupported)
                    .trust_status(TrustStatus::NotApplicable)
                    .observed_at(&observed_at)
                    .algorithm_version(C2PA_SDK_VERSION)
                    .failure_reason(Some("algorithm.unsupported".into()))
                    .supporting_artifact_hashes(base_hashes)
                    .policy_version(&policy.policy_version)
                    .execution_environment(env)
                    .limitations(vec![
                        "Unsupported C2PA cryptographic algorithm encountered.".to_string(),
                    ])
                    .build()?,
            );
            let report = reconcile(&observations, policy)?;
            Ok(C2paVerificationOutput {
                asset_id: ingested.asset_id,
                format: ingested.format,
                width: ingested.width,
                height: ingested.height,
                byte_len: ingested.byte_len,
                manifest_present: true,
                active_manifest_label: None,
                claim_generator: None,
                sdk_validation_state: None,
                raw_codes: vec!["algorithm.unsupported".to_string()],
                success_codes: Vec::new(),
                informational_codes: Vec::new(),
                failure_codes: vec!["algorithm.unsupported".to_string()],
                unknown_codes: Vec::new(),
                trust_assessment: None,
                provenance_graph: ProvenanceGraph {
                    active_manifest_label: None,
                    max_depth_limit: options.max_graph_depth,
                    max_nodes_limit: options.max_graph_nodes,
                    truncated: false,
                    cycle_detected: false,
                    nodes: BTreeMap::new(),
                    edges: Vec::new(),
                    limitations: vec!["Unsupported cryptographic signature algorithm.".to_string()],
                },
                observations,
                report,
                warnings,
            })
        }
        Err(other_err) => {
            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("c2pa-manifest-malformed")
                    .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                    .evidence_class(EvidenceClass::CryptographicFact)
                    .claim_type("c2pa.manifest_parse")
                    .asset_id(&ingested.asset_id)
                    .subject_region(SubjectRegion::metadata_box("jumbf"))
                    .verification_status(VerificationStatus::Failed)
                    .trust_status(TrustStatus::NotApplicable)
                    .observed_at(&observed_at)
                    .algorithm_version(C2PA_SDK_VERSION)
                    .failure_reason(Some(other_err.to_string().chars().take(480).collect()))
                    .supporting_artifact_hashes(base_hashes)
                    .policy_version(&policy.policy_version)
                    .execution_environment(env)
                    .limitations(vec![
                        "Malformed or corrupted JUMBF/CBOR manifest structure.".to_string(),
                    ])
                    .build()?,
            );
            let report = reconcile(&observations, policy)?;
            Ok(C2paVerificationOutput {
                asset_id: ingested.asset_id,
                format: ingested.format,
                width: ingested.width,
                height: ingested.height,
                byte_len: ingested.byte_len,
                manifest_present: true,
                active_manifest_label: None,
                claim_generator: None,
                sdk_validation_state: None,
                raw_codes: Vec::new(),
                success_codes: Vec::new(),
                informational_codes: Vec::new(),
                failure_codes: vec![other_err.to_string()],
                unknown_codes: Vec::new(),
                trust_assessment: None,
                provenance_graph: ProvenanceGraph {
                    active_manifest_label: None,
                    max_depth_limit: options.max_graph_depth,
                    max_nodes_limit: options.max_graph_nodes,
                    truncated: false,
                    cycle_detected: false,
                    nodes: BTreeMap::new(),
                    edges: Vec::new(),
                    limitations: vec!["JUMBF store parsing failed.".to_string()],
                },
                observations,
                report,
                warnings,
            })
        }
        Ok(reader) => {
            let sdk_state = format!("{:?}", reader.validation_state());
            let active_label = reader.active_label().map(ToString::to_string);
            let claim_generator = reader
                .active_manifest()
                .and_then(|m| m.claim_generator().map(ToString::to_string));

            let mut success_codes = Vec::new();
            let mut informational_codes = Vec::new();
            let mut failure_codes = Vec::new();
            let mut raw_codes = Vec::new();
            let mut unknown_codes = Vec::new();

            if let Some(vr) = reader.validation_results() {
                if let Some(am) = vr.active_manifest() {
                    for s in am.success() {
                        success_codes.push(s.code().to_string());
                        raw_codes.push(s.code().to_string());
                    }
                    for i in am.informational() {
                        informational_codes.push(i.code().to_string());
                        raw_codes.push(i.code().to_string());
                    }
                    for f in am.failure() {
                        failure_codes.push(f.code().to_string());
                        raw_codes.push(f.code().to_string());
                    }
                }
            }

            let mut has_unknown_code = false;
            let mut has_crypto_invalid = false;
            let mut has_crypto_failed = false;
            let mut has_crypto_unsupported = false;
            let mut has_crypto_unavailable = false;
            let mut has_crypto_valid = false;
            let mut sig_math_valid = false;

            for code in &success_codes {
                let m = map_validation_code(code, false);
                if !m.is_known_code {
                    has_unknown_code = true;
                    unknown_codes.push(code.clone());
                }
                if let Some(w) = m.warning {
                    warnings.push(w);
                }
                if code == "claimSignature.validated" {
                    sig_math_valid = true;
                }
                if m.evidence_class == EvidenceClass::CryptographicFact
                    && m.normalized_status == VerificationStatus::Valid
                {
                    has_crypto_valid = true;
                }
            }
            for code in &informational_codes {
                let m = map_validation_code(code, false);
                if !m.is_known_code {
                    has_unknown_code = true;
                    unknown_codes.push(code.clone());
                }
                if let Some(w) = m.warning {
                    warnings.push(w);
                }
            }
            for code in &failure_codes {
                let m = map_validation_code(code, true);
                if !m.is_known_code {
                    has_unknown_code = true;
                    unknown_codes.push(code.clone());
                }
                if let Some(w) = m.warning {
                    warnings.push(w);
                }
                if m.evidence_class == EvidenceClass::CryptographicFact {
                    match m.normalized_status {
                        VerificationStatus::Invalid => has_crypto_invalid = true,
                        VerificationStatus::Failed => has_crypto_failed = true,
                        VerificationStatus::Unsupported => has_crypto_unsupported = true,
                        VerificationStatus::Unavailable => has_crypto_unavailable = true,
                        _ => {}
                    }
                }
            }

            let crypto_status = if has_crypto_invalid {
                VerificationStatus::Invalid
            } else if has_crypto_failed {
                VerificationStatus::Failed
            } else if has_unknown_code || has_crypto_unsupported {
                VerificationStatus::Unsupported
            } else if has_crypto_unavailable {
                VerificationStatus::Unavailable
            } else if has_crypto_valid && sig_math_valid {
                VerificationStatus::Valid
            } else {
                VerificationStatus::Failed
            };

            let mut crypto_attrs = BTreeMap::new();
            crypto_attrs.insert(
                "sdk_validation_state".into(),
                serde_json::Value::String(sdk_state.clone()),
            );
            crypto_attrs.insert("raw_codes".into(), serde_json::json!(raw_codes));

            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("c2pa-crypto-binding")
                    .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                    .evidence_class(EvidenceClass::CryptographicFact)
                    .claim_type("c2pa.hard_binding_and_signature")
                    .asset_id(&ingested.asset_id)
                    .subject_region(SubjectRegion::whole_asset())
                    .verification_status(crypto_status)
                    .trust_status(TrustStatus::NotApplicable)
                    .observed_at(&observed_at)
                    .algorithm_version(C2PA_SDK_VERSION)
                    .calibration(Some(CalibrationInfo::deterministic()))
                    .failure_reason(if failure_codes.is_empty() {
                        None
                    } else {
                        Some(failure_codes.join(", ").chars().take(480).collect())
                    })
                    .supporting_artifact_hashes(base_hashes.clone())
                    .policy_version(&policy.policy_version)
                    .execution_environment(env.clone())
                    .attributes(crypto_attrs)
                    .limitations(vec![
                        "Cryptographic binding verifies only byte integrity under the embedded key, not real-world scene truthfulness (Rule 6)."
                            .to_string(),
                    ])
                    .build()?,
            );

            // Independent TrustPolicy evaluation (never relies on sdk validation_state alone)
            let path_valid = success_codes
                .iter()
                .any(|c| c == "signingCredential.trusted")
                && !failure_codes.iter().any(|c| {
                    matches!(
                        c.as_str(),
                        "signingCredential.untrusted" | "signingCredential.invalid"
                    )
                });

            let within_validity = success_codes.iter().any(|c| {
                c == "claimSignature.insideValidity" || c == "timeOfSigning.insideValidity"
            }) && !failure_codes.iter().any(|c| {
                matches!(
                    c.as_str(),
                    "signingCredential.expired" | "claimSignature.outsideValidity"
                )
            });

            let ts_status = if raw_codes
                .iter()
                .any(|c| matches!(c.as_str(), "timeStamp.mismatch" | "timeStamp.malformed"))
            {
                TimestampStatus::MismatchOrMalformed
            } else if raw_codes.iter().any(|c| c == "timeStamp.untrusted") {
                TimestampStatus::Untrusted
            } else if raw_codes.iter().any(|c| c == "timeStamp.outsideValidity") {
                TimestampStatus::OutsideValidity
            } else if success_codes.iter().any(|c| c == "timeStamp.trusted") {
                TimestampStatus::VerifiedTrusted
            } else {
                TimestampStatus::Absent
            };

            let rev_status = if raw_codes
                .iter()
                .any(|c| c == "signingCredential.ocsp.revoked")
            {
                RevocationStatus::Revoked
            } else if success_codes
                .iter()
                .any(|c| c == "signingCredential.ocsp.notRevoked")
            {
                RevocationStatus::NotRevokedStapled
            } else if raw_codes
                .iter()
                .any(|c| c == "signingCredential.ocsp.inaccessible")
            {
                RevocationStatus::Inaccessible
            } else if raw_codes
                .iter()
                .any(|c| c == "signingCredential.ocsp.skipped")
            {
                RevocationStatus::SkippedOffline
            } else {
                RevocationStatus::Unknown
            };

            let anchor_id = reader
                .active_manifest()
                .and_then(|m| m.signature_info())
                .and_then(|s| s.issuer.clone());

            let trust_inputs = TrustInputs {
                signature_math_valid: sig_math_valid,
                path_valid_to_anchor: path_valid,
                anchor_id,
                within_validity_period: within_validity,
                key_usage_valid: !failure_codes
                    .iter()
                    .any(|c| c == "signingCredential.invalid"),
                eku_valid: !failure_codes
                    .iter()
                    .any(|c| c == "signingCredential.invalid"),
                has_trusted_signing_time: ts_status == TimestampStatus::VerifiedTrusted,
                timestamp_status: ts_status,
                revocation_status: rev_status,
                trust_list_issued_epoch: Some(trust_policy.trust_list_issued_epoch),
                now_epoch: options
                    .validation_epoch
                    .unwrap_or(trust_policy.trust_list_issued_epoch),
            };

            let trust_eval = evaluate_trust_assessment(&trust_inputs, trust_policy, policy);
            let mut trust_attrs = BTreeMap::new();
            trust_attrs.insert(
                "revocation_checked".into(),
                serde_json::Value::Bool(rev_status == RevocationStatus::NotRevokedStapled),
            );
            trust_attrs.insert(
                "trust_profile".into(),
                serde_json::json!(trust_eval.profile),
            );
            trust_attrs.insert(
                "production_trusted".into(),
                serde_json::Value::Bool(trust_eval.production_trusted),
            );
            trust_attrs.insert(
                "trust_policy_digest_sha256".into(),
                serde_json::Value::String(trust_eval.trust_policy_digest_sha256.clone()),
            );

            let trust_vstat = match trust_eval.resolved_trust_status {
                TrustStatus::TrustedVerified => VerificationStatus::Valid,
                TrustStatus::TrustedOfflineUnchecked => VerificationStatus::Indeterminate,
                _ => VerificationStatus::Invalid,
            };

            let mut trust_lims = trust_eval.policy_notes.clone();
            if trust_lims.is_empty() {
                trust_lims.push(
                    "Signer credential assessed against configured offline trust policy.".into(),
                );
            }

            observations.push(
                EvidenceRecord::builder()
                    .evidence_id("c2pa-pki-trust")
                    .evidence_source(format!(
                        "cryptolens-trust-{}",
                        trust_policy.trust_policy_version
                    ))
                    .evidence_class(EvidenceClass::TrustPolicyObservation)
                    .claim_type("pki.x509_offline_policy")
                    .asset_id(&ingested.asset_id)
                    .subject_region(SubjectRegion::metadata_box("c2pa.signature"))
                    .verification_status(trust_vstat)
                    .trust_status(trust_eval.resolved_trust_status)
                    .observed_at(&observed_at)
                    .algorithm_version("rfc5280-offline-v1")
                    .calibration(Some(CalibrationInfo::deterministic()))
                    .supporting_artifact_hashes(base_hashes.clone())
                    .policy_version(&policy.policy_version)
                    .execution_environment(env.clone())
                    .attributes(trust_attrs)
                    .limitations(trust_lims)
                    .build()?,
            );

            let graph =
                build_provenance_graph(&reader, options.max_graph_depth, options.max_graph_nodes);

            let mut ing_failures: Vec<String> = graph
                .edges
                .iter()
                .flat_map(|e| e.validation_notes.iter())
                .filter(|n| n.starts_with("failure:"))
                .cloned()
                .collect();
            if let Some(vr) = reader.validation_results() {
                if let Some(deltas) = vr.ingredient_deltas() {
                    for d in deltas {
                        for f in d.validation_deltas().failure() {
                            ing_failures.push(format!("delta_failure:{}", f.code()));
                        }
                    }
                }
            }
            if !ing_failures.is_empty() {
                warnings.push(format!(
                    "Ancestor ingredient recorded historical validation failure(s): {}",
                    ing_failures.join(", ")
                ));
                observations.push(
                    EvidenceRecord::builder()
                        .evidence_id("c2pa-ingredient-history-failure")
                        .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                        .evidence_class(EvidenceClass::SignerAssertion)
                        .claim_type("c2pa.ingredient_history_validation")
                        .asset_id(&ingested.asset_id)
                        .subject_region(SubjectRegion::metadata_box("c2pa.ingredient"))
                        .verification_status(VerificationStatus::Invalid)
                        .trust_status(TrustStatus::NotApplicable)
                        .observed_at(&observed_at)
                        .algorithm_version(C2PA_SDK_VERSION)
                        .failure_reason(Some(ing_failures.join(", ").chars().take(480).collect()))
                        .supporting_artifact_hashes(base_hashes.clone())
                        .policy_version(&policy.policy_version)
                        .execution_environment(env.clone())
                        .limitations(vec![
                            "Ancestor ingredient manifest carried recorded validation failure(s); valid outer signature only attests to the derivative asset bytes."
                                .to_string(),
                        ])
                        .build()?,
                );
            }

            if let Some(active_key) = &active_label {
                if let Some(active_node) = graph.nodes.get(active_key) {
                    if let Some(first_dst) = active_node.declared_digital_source_types.first() {
                        let short_dst = first_dst.rsplit('/').next().unwrap_or(first_dst.as_str());
                        let mut a_attrs = BTreeMap::new();
                        a_attrs.insert(
                            "digital_source_type".into(),
                            serde_json::Value::String(short_dst.to_string()),
                        );
                        a_attrs.insert(
                            "full_uri".into(),
                            serde_json::Value::String(first_dst.clone()),
                        );

                        let assertion_trust =
                            if trust_eval.profile == TrustProfile::ResearchOnlyTest {
                                TrustStatus::SelfAsserted
                            } else {
                                trust_eval.resolved_trust_status
                            };

                        observations.push(
                            EvidenceRecord::builder()
                                .evidence_id("c2pa-signer-assertions")
                                .evidence_source(format!("c2pa-rs-{C2PA_SDK_VERSION}"))
                                .evidence_class(EvidenceClass::SignerAssertion)
                                .claim_type("c2pa.actions.digital_source_type")
                                .asset_id(&ingested.asset_id)
                                .subject_region(SubjectRegion::metadata_box("c2pa.actions"))
                                .verification_status(VerificationStatus::Valid)
                                .trust_status(assertion_trust)
                                .observed_at(&observed_at)
                                .algorithm_version(C2PA_SDK_VERSION)
                                .supporting_artifact_hashes(base_hashes)
                                .policy_version(&policy.policy_version)
                                .execution_environment(env)
                                .attributes(a_attrs)
                                .limitations(vec![
                                    "Declared digitalSourceType is a self-asserted claim bound to the manifest, not independent capture proof."
                                        .to_string(),
                                ])
                                .build()?,
                        );
                    }
                }
            }

            let report = reconcile(&observations, policy)?;
            Ok(C2paVerificationOutput {
                asset_id: ingested.asset_id,
                format: ingested.format,
                width: ingested.width,
                height: ingested.height,
                byte_len: ingested.byte_len,
                manifest_present: true,
                active_manifest_label: active_label,
                claim_generator,
                sdk_validation_state: Some(sdk_state),
                raw_codes,
                success_codes,
                informational_codes,
                failure_codes,
                unknown_codes,
                trust_assessment: Some(trust_eval),
                provenance_graph: graph,
                observations,
                report,
                warnings,
            })
        }
    }
}
