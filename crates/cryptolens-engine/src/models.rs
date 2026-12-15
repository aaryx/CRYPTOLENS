use crate::error::EngineError;
use cryptolens_policy::{TrustPolicyConfig, TrustProfile};
use cryptolens_types::sha256_prefixed;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::fs::OpenOptions;
use std::hash::BuildHasher;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_MODEL_FILE_BYTES: u64 = 512 * 1024 * 1024;
static MODEL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

struct ModelTempGuard {
    path: Option<PathBuf>,
}

impl Drop for ModelTempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelVersionRef {
    pub model_id: String,
    pub version: String,
    pub sha256: Option<String>,
    pub license: Option<String>,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalModelStatus {
    pub model_id: String,
    pub version: String,
    pub role: String,
    pub license: String,
    pub intended_use: String,
    pub research_only: bool,
    pub distribution_tier: String,
    pub expected_sha256: String,
    pub expected_size_bytes: u64,
    pub local_path: String,
    pub origin_url: Option<String>,
    pub supported_providers: Vec<String>,
    pub availability: String,
    pub actual_sha256: Option<String>,
    pub hash_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustPolicySummary {
    pub policy_version: String,
    pub profile: String,
    pub offline_mode: String,
    pub allows_network_revocation: bool,
    pub self_signed_trusted: bool,
    pub revocation_semantics: String,
    pub timestamp_semantics: String,
    pub trust_store_provenance: String,
    pub limitations: Vec<String>,
}

fn validate_safe_relpath(raw: &str) -> Result<PathBuf, EngineError> {
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(EngineError::ModelGovernance(format!(
            "Model lock path must be relative: {raw}"
        )));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(EngineError::ModelGovernance(format!(
                "Unsafe path traversal in model lock entry: {raw}"
            )));
        }
    }
    Ok(p.to_path_buf())
}

fn normalize_sha(s: &str) -> String {
    let clean = s.trim().to_ascii_lowercase();
    if clean.starts_with("sha256:") {
        clean
    } else {
        format!("sha256:{clean}")
    }
}

fn check_file_hash(full_path: &Path, expected_sha: &str) -> (String, Option<String>, bool) {
    let meta = match std::fs::symlink_metadata(full_path) {
        Ok(m) => m,
        Err(_) => return ("MISSING_EXTERNAL_NOT_PROVISIONED".into(), None, false),
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return ("UNSAFE_SYMLINK_OR_NON_REGULAR".into(), None, false);
    }
    if meta.len() > MAX_MODEL_FILE_BYTES {
        return ("SIZE_LIMIT_EXCEEDED".into(), None, false);
    }
    match std::fs::read(full_path) {
        Ok(bytes) => {
            let actual = sha256_prefixed(&bytes);
            if actual == expected_sha {
                ("AVAILABLE_VERIFIED".into(), Some(actual), true)
            } else {
                ("HASH_MISMATCH_REJECTED".into(), Some(actual), false)
            }
        }
        Err(_) => ("READ_ERROR".into(), None, false),
    }
}

/// Inspect `models/model-lock.json` and verify local model digests without any network calls.
pub fn inspect_local_models(
    lockfile_path: &Path,
    workspace_root: &Path,
) -> Result<Vec<LocalModelStatus>, EngineError> {
    let raw = std::fs::read_to_string(lockfile_path)
        .map_err(|e| EngineError::IoFailure(format!("Failed reading model lockfile: {e}")))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| EngineError::ModelGovernance(format!("Malformed model lock JSON: {e}")))?;

    let mut out = Vec::new();

    if let Some(arr) = val.get("artifacts").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item["artifact_id"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            let rel_str = item["local_path"].as_str().unwrap_or("");
            let rel = validate_safe_relpath(rel_str)?;
            let expected_sha = normalize_sha(item["sha256"].as_str().unwrap_or(""));
            let (availability, actual_sha, hash_verified) =
                check_file_hash(&workspace_root.join(&rel), &expected_sha);
            out.push(LocalModelStatus {
                model_id: id,
                version: "1.0.0".into(),
                role: item["role"].as_str().unwrap_or("watermark").to_string(),
                license: item["weight_license"]
                    .as_str()
                    .or_else(|| item["code_license"].as_str())
                    .unwrap_or("MIT")
                    .to_string(),
                intended_use: "Proactive watermark encoding/decoding (advisory soft-binding hint only)".into(),
                research_only: false,
                distribution_tier: "OPT_IN_EXTERNAL_PERMISSIVE".into(),
                expected_sha256: expected_sha,
                expected_size_bytes: item["size_bytes"].as_u64().unwrap_or(0),
                local_path: rel_str.to_string(),
                origin_url: item["origin_url"].as_str().map(ToString::to_string),
                supported_providers: vec!["native_cpu_onnx".into(), "wasm_simd".into()],
                availability,
                actual_sha256: actual_sha,
                hash_verified,
            });
        }
    }

    if let Some(arr) = val.get("models").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item["model_id"].as_str().unwrap_or("unknown").to_string();
            let rel_str = item["local_path"].as_str().unwrap_or("");
            let rel = validate_safe_relpath(rel_str)?;
            let expected_sha = normalize_sha(item["sha256"].as_str().unwrap_or(""));
            let tier = item["distribution_tier"]
                .as_str()
                .unwrap_or("EXTERNAL_OPT_IN")
                .to_string();
            let commercial = item["commercial_distribution_allowed"]
                .as_bool()
                .unwrap_or(false);
            let (availability, actual_sha, hash_verified) =
                check_file_hash(&workspace_root.join(&rel), &expected_sha);
            out.push(LocalModelStatus {
                model_id: id,
                version: "1.0.0".into(),
                role: item["role"].as_str().unwrap_or("forensic").to_string(),
                license: item["weight_license"].as_str().unwrap_or("UNKNOWN").to_string(),
                intended_use: if commercial {
                    "Optional passive pixel manipulation localization (probabilistic cue, not cryptographic proof)".into()
                } else {
                    "RESTRICTED nonprofit academic research evaluation only; excluded from OSS redistribution".into()
                },
                research_only: !commercial,
                distribution_tier: tier,
                expected_sha256: expected_sha,
                expected_size_bytes: item["size_bytes"].as_u64().unwrap_or(0),
                local_path: rel_str.to_string(),
                origin_url: item["weights_origin_repo"].as_str().map(ToString::to_string),
                supported_providers: vec!["native_cpu_onnx".into()],
                availability,
                actual_sha256: actual_sha,
                hash_verified,
            });
        }
    }

    Ok(out)
}

/// Parse and validate untrusted `model-lock.json` payload strictly without disk access.
pub fn parse_and_validate_model_lock_json(
    raw: &str,
) -> Result<Vec<(String, PathBuf, String)>, EngineError> {
    if raw.len() > 1024 * 1024 {
        return Err(EngineError::ModelGovernance(
            "Model lock JSON exceeds 1 MiB limit".into(),
        ));
    }
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| EngineError::ModelGovernance(format!("Malformed model lock JSON: {e}")))?;
    let mut parsed = Vec::new();
    for key in ["artifacts", "models"] {
        if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
            if arr.len() > 256 {
                return Err(EngineError::ModelGovernance(
                    "Model lock entry count exceeds bounded limit".into(),
                ));
            }
            for item in arr {
                let id = item
                    .get("artifact_id")
                    .or_else(|| item.get("model_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let rel_str = item
                    .get("local_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let rel = validate_safe_relpath(rel_str)?;
                let sha = normalize_sha(item.get("sha256").and_then(|v| v.as_str()).unwrap_or(""));
                parsed.push((id, rel, sha));
            }
        }
    }
    Ok(parsed)
}

/// Strictly verify caller-supplied local model bytes against a pinned lockfile SHA-256 entry
/// before staging/using the artifact (atomic temp write, rejects mismatch cleanly).
pub fn provision_verified_local_model(
    lockfile_path: &Path,
    workspace_root: &Path,
    model_id: &str,
    source_file: &Path,
) -> Result<LocalModelStatus, EngineError> {
    let entries = inspect_local_models(lockfile_path, workspace_root)?;
    let target = entries
        .into_iter()
        .find(|m| m.model_id == model_id)
        .ok_or_else(|| {
            EngineError::ModelGovernance(format!("Unknown model_id '{model_id}' in lockfile"))
        })?;

    if target.research_only {
        return Err(EngineError::ModelGovernance(format!(
            "Model '{model_id}' carries restricted research-only license ({}); manual research acceptance required outside default provisioning.",
            target.license
        )));
    }

    let rel = validate_safe_relpath(&target.local_path)?;
    let src_meta = std::fs::symlink_metadata(source_file)
        .map_err(|e| EngineError::IoFailure(format!("Failed inspecting model source file: {e}")))?;
    if is_reparse_or_symlink(&src_meta) || !src_meta.is_file() {
        return Err(EngineError::ModelGovernance(
            "Refusing symlink/reparse or non-regular model source file".into(),
        ));
    }
    if src_meta.len() > MAX_MODEL_FILE_BYTES {
        return Err(EngineError::ModelGovernance(format!(
            "Model source file ({} bytes) exceeds MAX_MODEL_FILE_BYTES ({MAX_MODEL_FILE_BYTES})",
            src_meta.len()
        )));
    }
    let bytes = std::fs::read(source_file)
        .map_err(|e| EngineError::IoFailure(format!("Failed reading model source file: {e}")))?;
    let actual_sha = sha256_prefixed(&bytes);
    if actual_sha != target.expected_sha256 {
        return Err(EngineError::ModelGovernance(format!(
            "SHA-256 mismatch for '{model_id}': expected {}, got {actual_sha}; artifact rejected",
            target.expected_sha256
        )));
    }

    let dest = workspace_root.join(&rel);
    if let Ok(dm) = std::fs::symlink_metadata(&dest) {
        if is_reparse_or_symlink(&dm) {
            return Err(EngineError::ModelGovernance(
                "Destination model path is a symlink or reparse point".into(),
            ));
        }
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| EngineError::IoFailure(format!("Failed creating model directory: {e}")))?;
    let p_meta = std::fs::symlink_metadata(parent)
        .map_err(|e| EngineError::IoFailure(format!("Failed inspecting model directory: {e}")))?;
    if is_reparse_or_symlink(&p_meta) {
        return Err(EngineError::ModelGovernance(
            "Model destination parent is a symlink or reparse point".into(),
        ));
    }

    let mut staged: Option<ModelTempGuard> = None;
    for _ in 0..8 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let seq = MODEL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let rand_seed = RandomState::new().hash_one((pid, seq, nanos));
        let mut h = Sha256::new();
        h.update(pid.to_le_bytes());
        h.update(seq.to_le_bytes());
        h.update(rand_seed.to_le_bytes());
        let tag = hex::encode(&h.finalize()[..8]);
        let cand = parent.join(format!(".cryptolens_model_{pid}_{tag}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&cand) {
            Ok(mut f) => {
                let mut guard = ModelTempGuard { path: Some(cand) };
                if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
                    return Err(EngineError::IoFailure(format!(
                        "Failed staging model file: {e}"
                    )));
                }
                let tmp_path = guard.path.clone().unwrap_or_default();
                if let Err(e) = std::fs::rename(&tmp_path, &dest) {
                    return Err(EngineError::IoFailure(format!(
                        "Failed finalizing verified model file: {e}"
                    )));
                }
                guard.path = None;
                staged = Some(guard);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(EngineError::IoFailure(format!(
                    "Failed creating exclusive model temp file: {e}"
                )));
            }
        }
    }
    if staged.is_none() {
        return Err(EngineError::IoFailure(
            "Failed creating unique exclusive temp file for model provisioning".into(),
        ));
    }

    let mut verified = target;
    verified.availability = "AVAILABLE_VERIFIED".into();
    verified.actual_sha256 = Some(actual_sha);
    verified.hash_verified = true;
    Ok(verified)
}

#[must_use]
pub fn inspect_trust_policy(
    tp: &TrustPolicyConfig,
    trust_anchors_supplied: bool,
) -> TrustPolicySummary {
    let profile_label = match tp.profile {
        TrustProfile::ExplicitUserTrust => "explicit_user_trust",
        TrustProfile::ResearchOnlyTest => "research_only_test",
        TrustProfile::StandardAligned => "standard_aligned",
    };
    let offline_mode = "offline_strict (zero OCSP/AIA/remote-manifest fetches)".to_string();
    let provenance = if trust_anchors_supplied {
        "User-supplied local PEM trust anchors (explicit, non-universal local trust scope)".into()
    } else if tp.profile == TrustProfile::ResearchOnlyTest {
        "Explicit opt-in research fixture CA profile (`*.test` fixture validation only)".into()
    } else {
        "Empty strict trust anchor store (external certificates evaluate as UNTRUSTED_SIGNER until an explicit anchor bundle is imported)".into()
    };

    TrustPolicySummary {
        policy_version: tp.trust_policy_version.clone(),
        profile: profile_label.into(),
        offline_mode,
        allows_network_revocation: false,
        self_signed_trusted: tp.allow_self_signed,
        revocation_semantics: "Requires stapled OCSP/CRL when online is forbidden; missing staple records REVOCATION_UNCHECKED_OFFLINE rather than NOT_REVOKED.".into(),
        timestamp_semantics: "Self-asserted signing headers are never trusted; expired certificates require verified RFC 3161 TSA token pre-expiry.".into(),
        trust_store_provenance: provenance,
        limitations: vec![
            "User-imported anchors apply locally and never confer global C2PA Trust List accreditation.".into(),
            "Offline verification cannot detect keys revoked after certificate or bundle issuance without fresh stapled OCSP/CRL.".into(),
        ],
    }
}
