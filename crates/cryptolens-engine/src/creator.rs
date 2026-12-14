use crate::error::EngineError;
use crate::report::{write_evidence_bundle, EvidenceBundleManifest, UnifiedAuditReport};
use crate::verify::{verify_media_contract, CancellationToken, NullProgressSink, VerifyOptions};
use cryptolens_provenance::{
    sign_research_asset, sign_research_asset_with_spatial_commitment, MediaFormat,
    ResearchSigningInput, SpatialSigningInput,
};
use cryptolens_spatial::CanonicalBounds;
use cryptolens_types::sha256_prefixed;
use pkcs8::EncryptedPrivateKeyInfo;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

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
        let cert_txt = std::str::from_utf8(&cert_chain_pem).map_err(|_| {
            EngineError::CreatorSigning("Certificate chain is not valid UTF-8 PEM".into())
        })?;
        if !cert_txt.contains("-----BEGIN CERTIFICATE-----") {
            return Err(EngineError::CreatorSigning(
                "Invalid certificate chain PEM: missing BEGIN CERTIFICATE marker".into(),
            ));
        }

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
        } else if raw_key_pem.contains(concat!("-----", "BEGIN PRIVATE KEY-----"))
            || raw_key_pem.contains(concat!("-----", "BEGIN EC PRIVATE KEY-----"))
        {
            raw_key_pem
        } else {
            return Err(EngineError::CreatorSigning(
                "Unsupported or malformed private key PEM (missing PRIVATE KEY header)".into(),
            ));
        };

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

/// Ordered 7-step local creator signing pipeline (`M10-T24`):
/// inspect -> forbid overwriting/accidental re-signing -> sign new copy -> self-verify atomically -> write -> emit receipt.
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

    // Step 7: Atomic write to destination path.
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EngineError::IoFailure(format!("Failed creating output dir: {e}")))?;
        }
    }
    let tmp_out = output_path.with_extension("cryptolens.tmp");
    std::fs::write(&tmp_out, &signed_bytes)
        .map_err(|e| EngineError::IoFailure(format!("Failed writing temp signed media: {e}")))?;
    std::fs::rename(&tmp_out, output_path)
        .map_err(|e| EngineError::IoFailure(format!("Failed finalizing signed media: {e}")))?;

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

    Ok((receipt, bundle_manifest))
}

fn mut_cancel_new() -> CancellationToken {
    CancellationToken::new()
}
