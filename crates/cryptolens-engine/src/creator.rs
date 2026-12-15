use crate::error::EngineError;
use crate::report::{
    validate_bundle_rel_path, write_evidence_bundle, EvidenceBundleManifest, UnifiedAuditReport,
};
use crate::verify::{verify_media_contract, CancellationToken, NullProgressSink, VerifyOptions};
use cryptolens_provenance::{
    sign_research_asset, sign_research_asset_with_spatial_commitment, MediaFormat,
    ResearchSigningInput, SpatialSigningInput,
};
use cryptolens_spatial::CanonicalBounds;
use cryptolens_types::sha256_prefixed;
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use pkcs8::EncryptedPrivateKeyInfo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::fs::OpenOptions;
use std::hash::BuildHasher;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const MAX_CREDENTIAL_CERT_BYTES: usize = 512 * 1024;
pub const MAX_CREDENTIAL_KEY_BYTES: usize = 256 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn create_exclusive_temp_in_dir(parent: &Path, bytes: &[u8]) -> Result<TempFileGuard, EngineError> {
    for _ in 0..8 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let r1 = RandomState::new().hash_one((pid, seq, nanos));
        let r2 = RandomState::new().hash_one((r1, nanos ^ 0x9E37_79B9_7F4A_7C15));
        let mut hasher = Sha256::new();
        hasher.update(pid.to_le_bytes());
        hasher.update(seq.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
        hasher.update(r1.to_le_bytes());
        hasher.update(r2.to_le_bytes());
        let tok = hex::encode(&hasher.finalize()[..12]);
        let candidate = parent.join(format!(".cryptolens-stage-{pid}-{tok}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut f) => {
                let guard = TempFileGuard::new(candidate);
                f.write_all(bytes).map_err(|e| {
                    EngineError::IoFailure(format!("Failed writing staged temp media: {e}"))
                })?;
                f.sync_all().map_err(|e| {
                    EngineError::IoFailure(format!("Failed syncing staged temp media: {e}"))
                })?;
                return Ok(guard);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(EngineError::IoFailure(format!(
                    "Failed creating exclusive staging temp file: {e}"
                )));
            }
        }
    }
    Err(EngineError::IoFailure(
        "Exhausted exclusive staging temp filename attempts".into(),
    ))
}

/// Non-logging credential container keeping passphrases and PEM private keys in `Zeroizing` buffers (`M10-T22`).
#[derive(Clone)]
pub struct LocalPemCredential {
    pub cert_chain_pem: Vec<u8>,
    key_pem: Zeroizing<String>,
    pub trust_anchor_pem: Option<Vec<u8>>,
    pub is_test_credential: bool,
    pub signer_label: String,
}

impl std::fmt::Debug for LocalPemCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPemCredential")
            .field("signer_label", &self.signer_label)
            .field("is_test_credential", &self.is_test_credential)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl LocalPemCredential {
    /// Load user or test PEM chain + PKCS#8 private key (supporting password-protected `ENCRYPTED PRIVATE KEY`).
    pub fn from_pem_inputs(
        cert_chain_pem: Vec<u8>,
        raw_key_pem: Zeroizing<String>,
        passphrase: Option<&Zeroizing<String>>,
        trust_anchor_pem: Option<Vec<u8>>,
        is_test_credential: bool,
        signer_label: String,
    ) -> Result<Self, EngineError> {
        if cert_chain_pem.is_empty() || cert_chain_pem.len() > MAX_CREDENTIAL_CERT_BYTES {
            return Err(EngineError::CreatorSigning(format!(
                "Certificate chain PEM size ({}) outside 1..={} byte limit",
                cert_chain_pem.len(),
                MAX_CREDENTIAL_CERT_BYTES
            )));
        }
        if raw_key_pem.is_empty() || raw_key_pem.len() > MAX_CREDENTIAL_KEY_BYTES {
            return Err(EngineError::CreatorSigning(format!(
                "Private key PEM size ({}) outside 1..={} byte limit",
                raw_key_pem.len(),
                MAX_CREDENTIAL_KEY_BYTES
            )));
        }
        if let Some(ref anch) = trust_anchor_pem {
            if anch.len() > MAX_CREDENTIAL_CERT_BYTES {
                return Err(EngineError::CreatorSigning(
                    "Trust anchor PEM exceeds maximum credential size limit".into(),
                ));
            }
        }

        let cert_txt = std::str::from_utf8(&cert_chain_pem).map_err(|_| {
            EngineError::CreatorSigning("Certificate chain is not valid UTF-8 PEM".into())
        })?;
        let begin_idx = cert_txt
            .find("-----BEGIN CERTIFICATE-----")
            .ok_or_else(|| {
                EngineError::CreatorSigning(
                    "Invalid certificate chain PEM: missing BEGIN CERTIFICATE marker".into(),
                )
            })?;
        let end_marker = "-----END CERTIFICATE-----";
        let end_rel = cert_txt[begin_idx..].find(end_marker).ok_or_else(|| {
            EngineError::CreatorSigning(
                "Invalid certificate chain PEM: missing END CERTIFICATE marker".into(),
            )
        })?;
        let leaf_pem = &cert_txt[begin_idx..begin_idx + end_rel + end_marker.len()];
        let (_cert_lbl, cert_doc) = pkcs8::Document::from_pem(leaf_pem).map_err(|e| {
            EngineError::CreatorSigning(format!("Malformed leaf certificate PEM/DER: {e}"))
        })?;

        let plain_key = if raw_key_pem
            .contains(concat!("-----", "BEGIN ENCRYPTED PRIVATE KEY-----"))
        {
            let pass = passphrase.ok_or_else(|| {
                EngineError::CreatorSigning(
                    "Private key is encrypted; supply passphrase without echoing or storing plaintext".into(),
                )
            })?;
            let (_label, doc) =
                pkcs8::SecretDocument::from_pem(raw_key_pem.as_str()).map_err(|e| {
                    EngineError::CreatorSigning(format!("Malformed encrypted PKCS#8 PEM: {e}"))
                })?;
            let enc = EncryptedPrivateKeyInfo::try_from(doc.as_bytes()).map_err(|e| {
                EngineError::CreatorSigning(format!("Invalid PKCS#8 encrypted envelope: {e}"))
            })?;
            let decrypted = enc.decrypt(pass.as_str()).map_err(|_| {
                EngineError::CreatorSigning(
                    "Failed decrypting PKCS#8 private key (wrong passphrase)".into(),
                )
            })?;
            decrypted
                .to_pem("PRIVATE KEY", pkcs8::LineEnding::LF)
                .map_err(|e| EngineError::CreatorSigning(format!("PKCS#8 re-encode error: {e}")))?
        } else if raw_key_pem.contains(concat!("-----", "BEGIN PRIVATE KEY-----")) {
            let _ = pkcs8::SecretDocument::from_pem(raw_key_pem.as_str()).map_err(|e| {
                EngineError::CreatorSigning(format!("Malformed PKCS#8 PRIVATE KEY PEM: {e}"))
            })?;
            raw_key_pem
        } else if raw_key_pem.contains(concat!("-----", "BEGIN EC PRIVATE KEY-----")) {
            let _ = pkcs8::SecretDocument::from_pem(raw_key_pem.as_str()).map_err(|e| {
                EngineError::CreatorSigning(format!("Malformed SEC1 EC PRIVATE KEY PEM: {e}"))
            })?;
            raw_key_pem
        } else {
            return Err(EngineError::CreatorSigning(
                "Unsupported or malformed private key PEM (missing PRIVATE KEY header)".into(),
            ));
        };

        if let Ok(sk) = SigningKey::from_pkcs8_pem(plain_key.as_str()) {
            let spki_der = sk.verifying_key().to_public_key_der().map_err(|e| {
                EngineError::CreatorSigning(format!("Failed encoding P-256 SPKI: {e}"))
            })?;
            let spki_bytes = spki_der.as_bytes();
            let cert_der = cert_doc.as_bytes();
            if !cert_der.windows(spki_bytes.len()).any(|w| w == spki_bytes) {
                return Err(EngineError::CreatorSigning(
                    "Leaf certificate SubjectPublicKeyInfo does not match P-256 signing private key".into(),
                ));
            }
        }

        Ok(Self {
            cert_chain_pem,
            key_pem: plain_key,
            trust_anchor_pem,
            is_test_credential,
            signer_label,
        })
    }

    #[must_use]
    pub fn key_pem_bytes(&self) -> &[u8] {
        self.key_pem.as_bytes()
    }
}

pub trait SigningProvider {
    fn provider_name(&self) -> &'static str;
    fn is_test_provider(&self) -> bool;
    fn sign_bytes(
        &self,
        source_bytes: &[u8],
        format: MediaFormat,
        digital_source_type: &str,
        embed_spatial_tiles: Option<(u32, u32, bool)>,
    ) -> Result<(Vec<u8>, Option<serde_json::Value>), EngineError>;
}

pub struct LocalPemSigningProvider {
    credential: LocalPemCredential,
}

impl LocalPemSigningProvider {
    #[must_use]
    pub fn new(credential: LocalPemCredential) -> Self {
        Self { credential }
    }
}

impl SigningProvider for LocalPemSigningProvider {
    fn provider_name(&self) -> &'static str {
        if self.credential.is_test_credential {
            "explicit_test_fixture_pem"
        } else {
            "local_user_pem_signer"
        }
    }

    fn is_test_provider(&self) -> bool {
        self.credential.is_test_credential
    }

    fn sign_bytes(
        &self,
        source_bytes: &[u8],
        format: MediaFormat,
        digital_source_type: &str,
        embed_spatial_tiles: Option<(u32, u32, bool)>,
    ) -> Result<(Vec<u8>, Option<serde_json::Value>), EngineError> {
        let _parsed_key =
            SigningKey::from_pkcs8_pem(self.credential.key_pem.as_str()).map_err(|e| {
                EngineError::CreatorSigning(format!(
                    "Unsupported or malformed PKCS#8 ES256 P-256 private key: {e}"
                ))
            })?;
        let generator = if self.is_test_provider() {
            "CRYPTOLENS_PRISM_Test_Signer/0.3.0-preview"
        } else {
            "CRYPTOLENS_PRISM_Local_Creator/0.3.0-preview"
        };

        if let Some((tile_w, tile_h, embed_leaves)) = embed_spatial_tiles {
            if matches!(format, MediaFormat::Jpeg | MediaFormat::Png) {
                let (signed, sp_bundle) = sign_research_asset_with_spatial_commitment(
                    &SpatialSigningInput {
                        source_bytes,
                        format,
                        claim_generator: generator,
                        digital_source_type_uri: digital_source_type,
                        cert_chain_pem: &self.credential.cert_chain_pem,
                        private_key_pem: self.credential.key_pem_bytes(),
                        tile_w,
                        tile_h,
                        embed_leaves,
                    },
                    &CanonicalBounds::default(),
                )?;
                let val = serde_json::to_value(&sp_bundle)
                    .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?;
                return Ok((signed, Some(val)));
            }
        }

        let signed = sign_research_asset(&ResearchSigningInput {
            source_bytes,
            format,
            claim_generator: generator,
            digital_source_type_uri: digital_source_type,
            cert_chain_pem: &self.credential.cert_chain_pem,
            private_key_pem: self.credential.key_pem_bytes(),
            parent_ingredient: None,
        })?;
        Ok((signed, None))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatermarkDeclaration {
    pub scheme: String,
    pub payload_locator_hex: String,
    pub psnr_db: Option<f64>,
    pub ssim: Option<f64>,
    pub post_embed_ber: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatorSignRequest {
    pub digital_source_type_uri: String,
    pub embed_spatial_commitment: bool,
    pub tile_w: u32,
    pub tile_h: u32,
    pub watermark_declaration: Option<WatermarkDeclaration>,
    pub allow_re_signing_existing_c2pa: bool,
}

impl Default for CreatorSignRequest {
    fn default() -> Self {
        Self {
            digital_source_type_uri:
                "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture".into(),
            embed_spatial_commitment: false,
            tile_w: 32,
            tile_h: 32,
            watermark_declaration: None,
            allow_re_signing_existing_c2pa: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatorSigningReceipt {
    pub schema_version: String,
    pub signing_provider: String,
    pub is_test_signature: bool,
    pub input_asset_sha256: String,
    pub output_asset_sha256: String,
    pub output_format: String,
    pub digital_source_type_uri: String,
    pub watermark_declaration: Option<WatermarkDeclaration>,
    pub verification_report: UnifiedAuditReport,
    pub trust_disclosure: String,
}

fn format_from_ext(ext: &str) -> Result<MediaFormat, EngineError> {
    match ext.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => Ok(MediaFormat::Jpeg),
        "png" => Ok(MediaFormat::Png),
        "mp4" => Ok(MediaFormat::Mp4),
        other => Err(EngineError::UnsupportedMedia(format!(
            "Unsupported creator signing format: {other}"
        ))),
    }
}

/// Ordered 7-step local creator signing pipeline (`M10-T24`, `M11-T08`):
/// inspect -> fail-closed destination/symlink/alias checks -> sign new copy -> self-verify ->
/// stage exclusive CSPRNG temp -> commit receipt bundle -> noclobber hard_link finalize.
pub fn run_creator_signing_workflow(
    input_path: &Path,
    output_path: &Path,
    receipt_dir: Option<&Path>,
    ext: &str,
    provider: &LocalPemSigningProvider,
    req: &CreatorSignRequest,
) -> Result<(CreatorSigningReceipt, Option<EvidenceBundleManifest>), EngineError> {
    if let (Ok(cin), Ok(cout)) = (
        std::fs::canonicalize(input_path),
        std::fs::canonicalize(output_path),
    ) {
        if cin == cout {
            return Err(EngineError::InvalidArguments(
                "Output path must differ from source media path (never overwrite original media)"
                    .into(),
            ));
        }
    } else if input_path == output_path {
        return Err(EngineError::InvalidArguments(
            "Output path must differ from source media path".into(),
        ));
    }

    let in_meta = std::fs::symlink_metadata(input_path).map_err(|e| {
        EngineError::IoFailure(format!(
            "Cannot stat input media '{}': {e}",
            input_path.display()
        ))
    })?;
    if is_reparse_or_symlink(&in_meta) || !in_meta.is_file() {
        return Err(EngineError::InvalidArguments(
            "Creator input path must be a regular non-symlink file".into(),
        ));
    }
    if std::fs::symlink_metadata(output_path).is_ok() {
        return Err(EngineError::InvalidArguments(format!(
            "Creator output destination '{}' already exists (or is a symlink/hard-link alias); refusing overwrite — specify a new output path",
            output_path.display()
        )));
    }
    let _fname_check = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| EngineError::InvalidArguments("Invalid creator output filename".into()))
        .and_then(validate_bundle_rel_path)?;

    let source_bytes = std::fs::read(input_path)
        .map_err(|e| EngineError::IoFailure(format!("Failed reading input media: {e}")))?;
    let input_sha = sha256_prefixed(&source_bytes);
    let fmt = format_from_ext(ext)?;

    // Step 1: Pre-sign inspection & protection against silently mutating already-signed media.
    let pre_opts = VerifyOptions {
        research_profile: provider.is_test_provider(),
        trust_anchors_pem: provider
            .credential
            .trust_anchor_pem
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok().map(ToString::to_string)),
        ..VerifyOptions::default()
    };
    let pre_report = verify_media_contract(
        &source_bytes,
        Some(ext),
        input_path.to_str().unwrap_or("source"),
        &pre_opts,
        &CancellationToken::new(),
        &mut NullProgressSink,
    )?;

    if pre_report.cryptographic_provenance.manifest_present && !req.allow_re_signing_existing_c2pa {
        return Err(EngineError::CreatorSigning(
            "Input media already contains an embedded C2PA manifest; refusing silent re-signing without explicit parent/re-sign flag".into(),
        ));
    }

    // Step 2–5: Sign into distinct output byte buffer.
    let spatial_cfg = if req.embed_spatial_commitment {
        Some((req.tile_w, req.tile_h, true))
    } else {
        None
    };
    let (signed_bytes, spatial_bundle_val) = provider.sign_bytes(
        &source_bytes,
        fmt,
        &req.digital_source_type_uri,
        spatial_cfg,
    )?;
    let output_sha = sha256_prefixed(&signed_bytes);
    let parsed_spatial = spatial_bundle_val
        .as_ref()
        .map(|val| serde_json::from_value(val.clone()))
        .transpose()
        .map_err(|e| EngineError::RuntimeFailure(format!("Failed parsing spatial bundle: {e}")))?;

    // Step 6: Mandatory independent post-signing self-verification BEFORE persisting output (`M10-T24`).
    let verify_opts = VerifyOptions {
        research_profile: provider.is_test_provider(),
        trust_anchors_pem: provider
            .credential
            .trust_anchor_pem
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok().map(ToString::to_string)),
        spatial_proof_bundle: parsed_spatial,
        ..VerifyOptions::default()
    };
    let post_report = verify_media_contract(
        &signed_bytes,
        Some(ext),
        output_path.to_str().unwrap_or("signed-output"),
        &verify_opts,
        &mut_cancel_new(),
        &mut NullProgressSink,
    )?;

    if !post_report.cryptographic_provenance.manifest_present
        || !post_report.cryptographic_provenance.claim_signature_valid
        || post_report.cryptographic_provenance.content_binding_status != "intact"
    {
        return Err(EngineError::CreatorSigning(
            "Post-signing self-verification failed; aborting atomically without writing signed artifact".into(),
        ));
    }

    // Step 7: Transactionally commit receipt bundle (if requested) + noclobber final output via exclusive CSPRNG temp.
    let out_parent = match output_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(pm) = std::fs::symlink_metadata(out_parent) {
        if is_reparse_or_symlink(&pm) || !pm.is_dir() {
            return Err(EngineError::InvalidArguments(
                "Creator output parent directory must not be a symlink/reparse point".into(),
            ));
        }
    }
    std::fs::create_dir_all(out_parent)
        .map_err(|e| EngineError::IoFailure(format!("Failed creating output dir: {e}")))?;

    let tmp_guard = create_exclusive_temp_in_dir(out_parent, &signed_bytes)?;

    let trust_disclosure = if provider.is_test_provider() {
        "Signed with local/test credentials; NEVER represented as an officially accredited C2PA Trust List certificate.".into()
    } else if provider.credential.trust_anchor_pem.is_some() {
        "Signed with local user PEM credential validated against caller-supplied local trust anchor; external verifiers require an explicit trust anchor or recognized CA.".into()
    } else {
        "Signed with local user PEM credential without universal CA trust endorsement; self-signed chains verify mathematically only until explicitly trusted.".into()
    };

    let receipt = CreatorSigningReceipt {
        schema_version: "cryptolens.creator_receipt.v1".into(),
        signing_provider: provider.provider_name().into(),
        is_test_signature: provider.is_test_provider(),
        input_asset_sha256: input_sha,
        output_asset_sha256: output_sha,
        output_format: fmt.as_str().into(),
        digital_source_type_uri: req.digital_source_type_uri.clone(),
        watermark_declaration: req.watermark_declaration.clone(),
        verification_report: post_report.clone(),
        trust_disclosure,
    };

    // Commit-point discipline: stage receipt bundle before exposing final media destination;
    // any bundle error rolls back tmp_guard cleanly leaving zero partial finalized media.
    let bundle_manifest = if let Some(rdir) = receipt_dir {
        let receipt_json = serde_json::to_vec_pretty(&receipt)
            .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?;
        let spatial_bytes = spatial_bundle_val
            .as_ref()
            .map(serde_json::to_vec_pretty)
            .transpose()
            .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?;
        let mut extra: Vec<(&str, &str, &[u8])> = vec![(
            "creator_receipt.json",
            "creator_signing_receipt",
            receipt_json.as_slice(),
        )];
        if let Some(ref spb) = spatial_bytes {
            extra.push((
                "spatial_proof_bundle.json",
                "spatial_merkle_commitment_bundle",
                spb.as_slice(),
            ));
        }
        Some(write_evidence_bundle(rdir, &post_report, &extra, None)?)
    } else {
        None
    };

    let tmp_path = tmp_guard.path.as_deref().ok_or_else(|| {
        EngineError::RuntimeFailure("Missing staged temp file prior to commit".into())
    })?;
    std::fs::hard_link(tmp_path, output_path).map_err(|e| {
        EngineError::IoFailure(format!(
            "Atomic creator output commit failed for '{}': {e}",
            output_path.display()
        ))
    })?;
    drop(tmp_guard);

    Ok((receipt, bundle_manifest))
}

fn mut_cancel_new() -> CancellationToken {
    CancellationToken::new()
}
