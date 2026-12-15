#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand, ValueEnum};
use cryptolens_engine::{
    discover_native_capabilities, inspect_local_models, inspect_media_contract,
    inspect_trust_policy, provision_verified_local_model, render_csv_header, render_csv_row,
    render_html_report, render_human_report, run_creator_signing_workflow,
    verify_evidence_bundle_with_policy, verify_media_contract, write_evidence_bundle,
    BundleVerifyPolicy, CancellationToken, CreatorSignRequest, EngineError, LocalPemCredential,
    LocalPemSigningProvider, ProgressSink, RedactMode, RuntimeVersionInfo, UnifiedAuditReport,
    VerifyOptions, WatermarkDeclaration,
};
use cryptolens_policy::{ExecutionProfile, TrustPolicyConfig};
use cryptolens_spatial::SpatialProofBundle;
use cryptolens_types::{sha256_prefixed, ExecutionMode, PolicyConfig};
use cryptolens_video::{TemporalSequenceBundle, VideoBoundsConfig};
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "cryptolens",
    version = "0.3.0-preview",
    about = "CRYPTOLENS PRISM — Offline privacy-preserving media provenance and forensic audit CLI (research-preview).",
    after_help = "Supported media: JPEG, PNG, monolithic H.264/AVC MP4.\nExit codes: 0=OK, 1=Runtime, 2=InvalidArgs, 3=UnsupportedMedia, 4=IO/Bundle/ModelError, 5=ResourceLimit/Cancelled, 6=IntegrityViolation(--fail-on-integrity-violation)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect media container framing, hashes, and resource bounds without full verification
    Inspect(InspectArgs),
    /// Run offline provenance, spatial, and container verification on an image or MP4 video
    Verify(VerifyArgs),
    /// Verify bounded batches of files or directories without following symlinks by default
    Batch(BatchArgs),
    /// Report supported formats, execution capabilities, and resource budgets
    Capabilities(JsonFlagArg),
    /// Inspect or verify local SHA-256-pinned ONNX model assets (offline by default)
    Models {
        #[command(subcommand)]
        action: ModelsCommand,
    },
    /// Ordered local creator signing workflow (never overwrites original media)
    Creator {
        #[command(subcommand)]
        action: CreatorCommand,
    },
    /// Verify exported evidence bundles or inspect offline PKI trust policy
    Report {
        #[command(subcommand)]
        action: ReportCommand,
    },
    /// Run sanitized local environment diagnostics (no secret env vars or private keys logged)
    Doctor(DoctorArgs),
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    Fast,
    Balanced,
    DeepResearch,
}

impl From<ProfileArg> for ExecutionProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Fast => Self::Fast,
            ProfileArg::Balanced => Self::Balanced,
            ProfileArg::DeepResearch => Self::DeepResearch,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum TrustModeArg {
    OfflineStrict,
    CachedBundle,
}

impl From<TrustModeArg> for ExecutionMode {
    fn from(value: TrustModeArg) -> Self {
        match value {
            TrustModeArg::OfflineStrict => Self::OfflineStrict,
            TrustModeArg::CachedBundle => Self::CachedTrustBundle,
        }
    }
}

#[derive(Args)]
struct JsonFlagArg {
    /// Emit structured JSON on stdout (diagnostics stay on stderr)
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct InspectArgs {
    /// Path to local JPEG, PNG, or MP4 file
    path: PathBuf,
    /// Emit structured JSON on stdout
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    /// Path to local JPEG, PNG, or MP4 file
    path: PathBuf,
    /// Resource and analysis profile
    #[arg(long, value_enum, default_value_t = ProfileArg::Fast)]
    profile: ProfileArg,
    /// Offline trust policy evaluation mode
    #[arg(long, value_enum, default_value_t = TrustModeArg::OfflineStrict)]
    trust_mode: TrustModeArg,
    /// Optional PEM file of explicit local C2PA root/trust anchors
    #[arg(long)]
    anchors: Option<PathBuf>,
    /// Optional C2PA sidecar manifest bytes
    #[arg(long)]
    sidecar: Option<PathBuf>,
    /// Optional spatial Merkle proof bundle JSON
    #[arg(long)]
    spatial_proof: Option<PathBuf>,
    /// Optional experimental temporal Merkle bundle JSON
    #[arg(long)]
    temporal_proof: Option<PathBuf>,
    /// Validation timestamp override (Unix epoch seconds)
    #[arg(long)]
    now_epoch: Option<u64>,
    /// Opt into test/research trust profile (never enable for external user validation)
    #[arg(long)]
    research_profile: bool,
    /// Retain raw local filesystem path in report instead of basename-only redaction
    #[arg(long)]
    no_redact: bool,
    /// Emit structured JSON report on stdout
    #[arg(long)]
    json: bool,
    /// Write JSON audit report to file
    #[arg(long)]
    out: Option<PathBuf>,
    /// Write self-contained escaped HTML report to file (zero external resources)
    #[arg(long)]
    html: Option<PathBuf>,
    /// Export self-verifiable local evidence bundle into target directory
    #[arg(long)]
    bundle_dir: Option<PathBuf>,
    /// Optional unencrypted P-256 PKCS#8 PEM key for ES256 report-integrity attestation ONLY
    #[arg(long)]
    bundle_key: Option<PathBuf>,
    /// Return exit code 6 if cryptographic provenance or spatial commitment integrity fails
    #[arg(long)]
    fail_on_integrity_violation: bool,
    /// Emit stage progress notifications to stderr
    #[arg(long)]
    progress: bool,
}

#[derive(Args)]
struct BatchArgs {
    /// Local files or directories to verify
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Explicitly authorize descending into subdirectories
    #[arg(long)]
    recursive: bool,
    /// Explicitly allow following symbolic links (skipped by default)
    #[arg(long)]
    follow_symlinks: bool,
    /// Maximum number of files processed cleanly in one batch
    #[arg(long, default_value_t = 128)]
    max_files: usize,
    /// Analysis profile
    #[arg(long, value_enum, default_value_t = ProfileArg::Fast)]
    profile: ProfileArg,
    /// Optional PEM file of local C2PA trust anchors
    #[arg(long)]
    anchors: Option<PathBuf>,
    /// Opt into test/research trust profile
    #[arg(long)]
    research_profile: bool,
    /// Retain full source paths instead of shareable default redaction
    #[arg(long)]
    no_redact: bool,
    /// Directory where per-file audit reports will be written safely (never copies source media)
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Write summary CSV file
    #[arg(long)]
    csv: Option<PathBuf>,
    /// Emit structured JSON summary on stdout
    #[arg(long)]
    json: bool,
    /// Return exit code 6 if any asset has verified cryptographic integrity failure
    #[arg(long)]
    fail_on_integrity_violation: bool,
}

#[derive(Subcommand)]
enum ModelsCommand {
    /// List locked models, licenses, SHA-256 digests, and local availability
    List {
        #[arg(long, default_value = "models/model-lock.json")]
        lockfile: PathBuf,
        #[arg(long, default_value = ".")]
        workspace_root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Provision and SHA-256-verify an explicitly provided local ONNX file into workspace models/
    Provision {
        #[arg(long)]
        model_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "models/model-lock.json")]
        lockfile: PathBuf,
        #[arg(long, default_value = ".")]
        workspace_root: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct CreatorSignArgs {
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    /// Environment variable name holding passphrase for encrypted PKCS#8 key (never CLI literal)
    #[arg(long)]
    passphrase_env: Option<String>,
    /// Read PKCS#8 passphrase cleanly from stdin (single line)
    #[arg(long)]
    passphrase_stdin: bool,
    #[arg(long)]
    anchors: Option<PathBuf>,
    #[arg(
        long,
        default_value = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
    )]
    source_type: String,
    #[arg(long)]
    embed_spatial: bool,
    #[arg(long)]
    watermark_json: Option<PathBuf>,
    #[arg(long)]
    allow_re_sign: bool,
    /// Mark credentials explicitly as non-production test fixture keys
    #[arg(long)]
    test_credential: bool,
    /// Optional directory for creator_receipt.json + evidence bundle
    #[arg(long)]
    receipt_dir: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum CreatorCommand {
    /// Inspect input media and preview supported signing options prior to signing
    Prepare {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Execute 7-step local creator signing workflow into a NEW output file (never overwrites source)
    Sign(Box<CreatorSignArgs>),
}

#[derive(Subcommand)]
enum ReportCommand {
    /// Verify artifact hashes, mandatory reports, canonical digest, and optional ES256 attestation
    VerifyBundle {
        /// Bundle directory or bundle_manifest.json path
        path: PathBuf,
        /// Require a mathematically valid ES256 signature on the bundle
        #[arg(long)]
        require_signature: bool,
        /// Verify the bundle signer matches an explicitly configured SPKI public key PEM file
        #[arg(long)]
        expected_signer: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect configured offline PKI trust policy rules and caveats
    TrustPolicy {
        #[arg(long)]
        anchors: Option<PathBuf>,
        #[arg(long)]
        research_profile: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct DoctorArgs {
    #[arg(long, default_value = "models/model-lock.json")]
    lockfile: PathBuf,
    #[arg(long, default_value = ".")]
    workspace_root: PathBuf,
    #[arg(long)]
    json: bool,
}

struct StderrProgressSink {
    enabled: bool,
}

impl ProgressSink for StderrProgressSink {
    fn on_progress(&mut self, stage: &str, percent: u8, detail: &str) {
        if self.enabled {
            eprintln!("[{percent:>3}%] {stage}: {detail}");
        }
    }
}

fn extension_hint(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
}

fn read_bytes_bounded_checked(path: &Path, max_bytes: usize) -> Result<Vec<u8>, EngineError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| EngineError::IoFailure(format!("Cannot stat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(EngineError::InvalidArguments(format!(
            "Expected regular file, found directory or non-file: '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(EngineError::ResourceLimit(format!(
            "File '{}' ({} bytes) exceeds maximum limit ({} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    std::fs::read(path)
        .map_err(|e| EngineError::IoFailure(format!("Failed reading '{}': {e}", path.display())))
}

fn cmd_inspect(args: &InspectArgs) -> Result<u8, EngineError> {
    let policy = PolicyConfig::default();
    let vbounds = VideoBoundsConfig::default();
    let bytes = read_bytes_bounded_checked(&args.path, policy.max_file_bytes)?;
    let ext = extension_hint(&args.path);
    let insp = inspect_media_contract(&bytes, ext.as_deref(), &policy, &vbounds)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&insp)
                .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
        );
    } else {
        println!(
            "Format: {} ({}) | Size: {} bytes | SHA-256: {}",
            insp.format, insp.media_type, insp.file_size_bytes, insp.asset_id
        );
        if let Some(dim) = insp.dimensions {
            println!("Dimensions: {}x{}", dim.width, dim.height);
        }
        if let Some(dur) = insp.duration_secs {
            println!("Duration: {dur:.3}s");
        }
    }
    Ok(0)
}

fn execute_single_verify(
    path: &Path,
    opts: &VerifyOptions,
    progress_enabled: bool,
) -> Result<UnifiedAuditReport, EngineError> {
    let bytes = read_bytes_bounded_checked(path, opts.policy_config.max_file_bytes)?;
    let ext = extension_hint(path);
    let mut sink = StderrProgressSink {
        enabled: progress_enabled,
    };
    verify_media_contract(
        &bytes,
        ext.as_deref(),
        &path.to_string_lossy(),
        opts,
        &CancellationToken::new(),
        &mut sink,
    )
}

fn cmd_verify(args: &VerifyArgs) -> Result<u8, EngineError> {
    let anchors = args
        .anchors
        .as_ref()
        .map(|p| {
            std::fs::read_to_string(p).map_err(|e| {
                EngineError::IoFailure(format!("Failed reading anchors '{}': {e}", p.display()))
            })
        })
        .transpose()?;
    let sidecar = args
        .sidecar
        .as_ref()
        .map(|p| {
            std::fs::read(p).map_err(|e| {
                EngineError::IoFailure(format!("Failed reading sidecar '{}': {e}", p.display()))
            })
        })
        .transpose()?;
    let sp_bundle: Option<SpatialProofBundle> = args
        .spatial_proof
        .as_ref()
        .map(|p| {
            let txt = std::fs::read_to_string(p).map_err(|e| {
                EngineError::IoFailure(format!("Failed reading spatial proof: {e}"))
            })?;
            serde_json::from_str(&txt).map_err(|e| {
                EngineError::InvalidArguments(format!("Invalid spatial proof JSON: {e}"))
            })
        })
        .transpose()?;
    let tp_bundle: Option<TemporalSequenceBundle> = args
        .temporal_proof
        .as_ref()
        .map(|p| {
            let txt = std::fs::read_to_string(p).map_err(|e| {
                EngineError::IoFailure(format!("Failed reading temporal proof: {e}"))
            })?;
            serde_json::from_str(&txt).map_err(|e| {
                EngineError::InvalidArguments(format!("Invalid temporal proof JSON: {e}"))
            })
        })
        .transpose()?;

    let redact = if args.no_redact {
        RedactMode::FullLocal
    } else {
        RedactMode::ShareableDefault
    };

    let opts = VerifyOptions {
        profile: args.profile.into(),
        mode: args.trust_mode.into(),
        research_profile: args.research_profile,
        trust_anchors_pem: anchors,
        sidecar_manifest_bytes: sidecar,
        validation_epoch: args.now_epoch,
        spatial_proof_bundle: sp_bundle,
        temporal_proof_bundle: tp_bundle,
        temporal_decoded_frames: None,
        redact_mode: redact,
        policy_config: PolicyConfig::default(),
        video_bounds: VideoBoundsConfig::default(),
    };
    let rep = execute_single_verify(&args.path, &opts, args.progress)?;

    let rep_json = serde_json::to_string_pretty(&rep)
        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?;

    if let Some(out_p) = &args.out {
        std::fs::write(out_p, rep_json.as_bytes()).map_err(|e| {
            EngineError::IoFailure(format!("Failed writing report '{}': {e}", out_p.display()))
        })?;
    }
    if let Some(html_p) = &args.html {
        let html = render_html_report(&rep);
        std::fs::write(html_p, html.as_bytes()).map_err(|e| {
            EngineError::IoFailure(format!("Failed writing HTML '{}': {e}", html_p.display()))
        })?;
    }
    if let Some(bdir) = &args.bundle_dir {
        let key_pem = args
            .bundle_key
            .as_ref()
            .map(|kp| {
                std::fs::read_to_string(kp)
                    .map(Zeroizing::new)
                    .map_err(|e| EngineError::IoFailure(format!("Failed reading bundle key: {e}")))
            })
            .transpose()?;
        write_evidence_bundle(bdir, &rep, &[], key_pem.as_ref())?;
    }

    if args.json {
        println!("{rep_json}");
    } else {
        println!("{}", render_human_report(&rep));
    }

    if args.fail_on_integrity_violation
        && !rep.warning_tiers.verified_cryptographic_failures.is_empty()
    {
        return Ok(6);
    }
    Ok(0)
}

#[derive(Serialize)]
struct BatchItemSummary {
    input_label: String,
    status: String,
    exit_code: u8,
    asset_id: Option<String>,
    verdict_class: Option<String>,
    output_report: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct BatchSummaryReport {
    schema_version: String,
    total_discovered: usize,
    processed: usize,
    skipped_symlinks: usize,
    integrity_failures: usize,
    errors: usize,
    items: Vec<BatchItemSummary>,
}

fn collect_batch_targets(
    inputs: &[PathBuf],
    recursive: bool,
    follow_symlinks: bool,
    max_files: usize,
) -> Result<(Vec<PathBuf>, usize), EngineError> {
    if max_files == 0 || max_files > 10_000 {
        return Err(EngineError::InvalidArguments(
            "--max-files must be within [1, 10000]".into(),
        ));
    }

    let mut queue: Vec<PathBuf> = inputs.to_vec();
    let mut files = Vec::new();
    let mut visited = BTreeSet::new();
    let mut skipped_symlinks = 0_usize;

    while let Some(p) = queue.pop() {
        let sym_meta = std::fs::symlink_metadata(&p).map_err(|e| {
            EngineError::IoFailure(format!("Cannot inspect batch entry '{}': {e}", p.display()))
        })?;
        if sym_meta.file_type().is_symlink() && !follow_symlinks {
            skipped_symlinks += 1;
            continue;
        }
        if sym_meta.is_dir() {
            if !recursive {
                return Err(EngineError::InvalidArguments(format!(
                    "Directory '{}' requires --recursive to traverse explicitly",
                    p.display()
                )));
            }
            let canon = std::fs::canonicalize(&p).map_err(|e| {
                EngineError::IoFailure(format!("Cannot canonicalize dir '{}': {e}", p.display()))
            })?;
            if !visited.insert(canon) {
                continue;
            }
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&p)
                .map_err(|e| {
                    EngineError::IoFailure(format!("Failed reading dir '{}': {e}", p.display()))
                })?
                .filter_map(|e| e.ok().map(|x| x.path()))
                .collect();
            entries.sort();
            entries.reverse();
            queue.extend(entries);
        } else if sym_meta.is_file() {
            files.push(p);
            if files.len() > max_files {
                return Err(EngineError::ResourceLimit(format!(
                    "Batch file count exceeds --max-files limit ({max_files})"
                )));
            }
        }
    }
    Ok((files, skipped_symlinks))
}

fn cmd_batch(args: &BatchArgs) -> Result<u8, EngineError> {
    let anchors = args
        .anchors
        .as_ref()
        .map(|p| std::fs::read_to_string(p).map_err(|e| EngineError::IoFailure(e.to_string())))
        .transpose()?;

    let (files, skipped_symlinks) = collect_batch_targets(
        &args.inputs,
        args.recursive,
        args.follow_symlinks,
        args.max_files,
    )?;

    if let Some(out_dir) = &args.out_dir {
        std::fs::create_dir_all(out_dir)
            .map_err(|e| EngineError::IoFailure(format!("Failed creating batch out-dir: {e}")))?;
        let out_canon = std::fs::canonicalize(out_dir)
            .map_err(|e| EngineError::IoFailure(format!("Canonicalize out-dir failed: {e}")))?;
        for f in &files {
            if let Ok(fc) = std::fs::canonicalize(f) {
                if fc.starts_with(&out_canon) {
                    return Err(EngineError::InvalidArguments(format!(
                        "Input '{}' cannot reside inside report output directory '{}'",
                        f.display(),
                        out_dir.display()
                    )));
                }
            }
        }
    }

    let redact = if args.no_redact {
        RedactMode::FullLocal
    } else {
        RedactMode::ShareableDefault
    };

    let mut items = Vec::with_capacity(files.len());
    let mut csv_rows = vec![render_csv_header().to_string()];
    let mut integrity_failures = 0_usize;
    let mut error_count = 0_usize;

    let batch_opts = VerifyOptions {
        profile: args.profile.into(),
        mode: ExecutionMode::OfflineStrict,
        research_profile: args.research_profile,
        trust_anchors_pem: anchors,
        sidecar_manifest_bytes: None,
        validation_epoch: None,
        spatial_proof_bundle: None,
        temporal_proof_bundle: None,
        temporal_decoded_frames: None,
        redact_mode: redact,
        policy_config: PolicyConfig::default(),
        video_bounds: VideoBoundsConfig::default(),
    };

    for f in &files {
        let res = execute_single_verify(f, &batch_opts, false);
        let label = if args.no_redact {
            f.to_string_lossy().to_string()
        } else {
            f.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("media")
                .to_string()
        };
        match res {
            Ok(rep) => {
                let has_fail = !rep.warning_tiers.verified_cryptographic_failures.is_empty();
                if has_fail {
                    integrity_failures += 1;
                }
                csv_rows.push(render_csv_row(&rep));

                let mut out_rel: Option<String> = None;
                if let Some(out_dir) = &args.out_dir {
                    let safe_stem: String = f
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("item")
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let short_id = sha256_prefixed(f.to_string_lossy().as_bytes())
                        .trim_start_matches("sha256:")
                        .chars()
                        .take(8)
                        .collect::<String>();
                    let fname = format!("{safe_stem}_{short_id}.audit.json");
                    let dest = out_dir.join(&fname);
                    let tmp = out_dir.join(format!("{fname}.tmp"));
                    let json = serde_json::to_string_pretty(&rep)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?;
                    std::fs::write(&tmp, json.as_bytes())
                        .map_err(|e| EngineError::IoFailure(e.to_string()))?;
                    std::fs::rename(&tmp, &dest)
                        .map_err(|e| EngineError::IoFailure(e.to_string()))?;
                    out_rel = Some(fname);
                }

                items.push(BatchItemSummary {
                    input_label: label,
                    status: if has_fail {
                        "integrity_failure".into()
                    } else {
                        "ok".into()
                    },
                    exit_code: if has_fail { 6 } else { 0 },
                    asset_id: Some(rep.media.asset_id),
                    verdict_class: Some(rep.summary.verdict_class),
                    output_report: out_rel,
                    error: None,
                });
            }
            Err(e) => {
                error_count += 1;
                items.push(BatchItemSummary {
                    input_label: label,
                    status: "error".into(),
                    exit_code: e.exit_code(),
                    asset_id: None,
                    verdict_class: None,
                    output_report: None,
                    error: Some(e.to_string()),
                });
            }
        }
    }

    if let Some(csv_p) = &args.csv {
        let tmp = csv_p.with_extension("csv.tmp");
        std::fs::write(&tmp, csv_rows.join("\n").as_bytes())
            .map_err(|e| EngineError::IoFailure(e.to_string()))?;
        std::fs::rename(&tmp, csv_p).map_err(|e| EngineError::IoFailure(e.to_string()))?;
    }

    let summary = BatchSummaryReport {
        schema_version: "cryptolens.batch_summary.v1".into(),
        total_discovered: files.len() + skipped_symlinks,
        processed: files.len(),
        skipped_symlinks,
        integrity_failures,
        errors: error_count,
        items,
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary)
                .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
        );
    } else {
        println!(
            "Batch processed={} skipped_symlinks={} integrity_failures={} errors={}",
            summary.processed, summary.skipped_symlinks, summary.integrity_failures, summary.errors
        );
    }

    if args.fail_on_integrity_violation && integrity_failures > 0 {
        return Ok(6);
    }
    Ok(0)
}

fn cmd_capabilities(json: bool) -> Result<u8, EngineError> {
    let info = RuntimeVersionInfo::default();
    let caps = discover_native_capabilities();
    let payload = serde_json::json!({
        "engine": info,
        "supported_media_formats": ["jpeg", "png", "mp4_h264_monolithic"],
        "unsupported_media_formats": ["webp", "apng", "hevc", "av1", "mkv", "fragmented_mp4", "encrypted_cenc"],
        "capabilities": caps,
        "network_default": "offline_strict",
        "discrete_hardware_webgpu_verified": false,
    });
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
        );
    } else {
        println!("CRYPTOLENS {}", info.product_version);
        println!("Supported: jpeg, png, mp4 (monolithic H.264/AVC)");
        println!("Native CPU: verified | Discrete Hardware GPU: NOT VERIFIED");
        println!("Network mode: offline_strict (zero network requests during analysis)");
    }
    Ok(0)
}

fn cmd_models(action: &ModelsCommand) -> Result<u8, EngineError> {
    match action {
        ModelsCommand::List {
            lockfile,
            workspace_root,
            json,
        } => {
            let entries = inspect_local_models(lockfile, workspace_root)?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entries)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
                );
            } else {
                for m in entries {
                    println!(
                        "{} | license={} | tier={} | status={} | hash_verified={}",
                        m.model_id, m.license, m.distribution_tier, m.availability, m.hash_verified
                    );
                }
            }
            Ok(0)
        }
        ModelsCommand::Provision {
            model_id,
            file,
            lockfile,
            workspace_root,
            json,
        } => {
            let res = provision_verified_local_model(lockfile, workspace_root, model_id, file)?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
                );
            } else {
                println!(
                    "Verified & provisioned '{}' -> {} ({})",
                    res.model_id,
                    res.local_path,
                    res.actual_sha256.unwrap_or_default()
                );
            }
            Ok(0)
        }
    }
}

fn read_passphrase(
    env_var: Option<&str>,
    from_stdin: bool,
) -> Result<Option<Zeroizing<String>>, EngineError> {
    if let Some(var) = env_var {
        let val = std::env::var(var).map_err(|_| {
            EngineError::InvalidArguments(format!(
                "Passphrase environment variable '{var}' is unset"
            ))
        })?;
        return Ok(Some(Zeroizing::new(val)));
    }
    if from_stdin {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| EngineError::IoFailure(format!("Failed reading stdin passphrase: {e}")))?;
        let trimmed = Zeroizing::new(buf.trim_end_matches(['\r', '\n']).to_string());
        return Ok(Some(trimmed));
    }
    Ok(None)
}

fn cmd_creator(action: &CreatorCommand) -> Result<u8, EngineError> {
    match action {
        CreatorCommand::Prepare { input, json } => {
            let policy = PolicyConfig::default();
            let bytes = read_bytes_bounded_checked(input, policy.max_file_bytes)?;
            let ext = extension_hint(input);
            let insp = inspect_media_contract(
                &bytes,
                ext.as_deref(),
                &policy,
                &VideoBoundsConfig::default(),
            )?;
            let out = serde_json::json!({
                "source_inspection": insp,
                "supported_signing_algorithms": ["ES256 (ECDSA P-256 + PKCS#8 PEM)"],
                "supported_spatial_commitment": insp.media_type == "image",
                "requires_separate_output_path": true,
            });
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
                );
            } else {
                println!(
                    "Ready for creator signing: {} ({}, {}) — pass --output to a new file.",
                    insp.asset_id, insp.media_type, insp.format
                );
            }
            Ok(0)
        }
        CreatorCommand::Sign(sargs) => {
            let cert_pem = std::fs::read(&sargs.cert).map_err(|e| {
                EngineError::IoFailure(format!(
                    "Failed reading cert '{}': {e}",
                    sargs.cert.display()
                ))
            })?;
            let key_raw = Zeroizing::new(std::fs::read_to_string(&sargs.key).map_err(|e| {
                EngineError::IoFailure(format!("Failed reading key '{}': {e}", sargs.key.display()))
            })?);
            let pass = read_passphrase(sargs.passphrase_env.as_deref(), sargs.passphrase_stdin)?;
            let anchor_pem = sargs
                .anchors
                .as_ref()
                .map(|p| std::fs::read(p).map_err(|e| EngineError::IoFailure(e.to_string())))
                .transpose()?;
            let wm_decl: Option<WatermarkDeclaration> = sargs
                .watermark_json
                .as_ref()
                .map(|p| {
                    let raw = std::fs::read_to_string(p)
                        .map_err(|e| EngineError::IoFailure(e.to_string()))?;
                    serde_json::from_str(&raw).map_err(|e| {
                        EngineError::InvalidArguments(format!(
                            "Invalid watermark declaration JSON: {e}"
                        ))
                    })
                })
                .transpose()?;

            let cred = LocalPemCredential::from_pem_inputs(
                cert_pem,
                key_raw,
                pass.as_ref(),
                anchor_pem,
                sargs.test_credential,
                if sargs.test_credential {
                    "explicit-test-credential".into()
                } else {
                    "local-creator-pem".into()
                },
            )?;
            let provider = LocalPemSigningProvider::new(cred);
            let ext = extension_hint(&sargs.input).unwrap_or_default();
            let req = CreatorSignRequest {
                digital_source_type_uri: sargs.source_type.clone(),
                embed_spatial_commitment: sargs.embed_spatial,
                tile_w: 32,
                tile_h: 32,
                watermark_declaration: wm_decl,
                allow_re_signing_existing_c2pa: sargs.allow_re_sign,
            };

            let (receipt, bundle) = run_creator_signing_workflow(
                &sargs.input,
                &sargs.output,
                sargs.receipt_dir.as_deref(),
                &ext,
                &provider,
                &req,
            )?;

            if sargs.json {
                let out = serde_json::json!({
                    "receipt": receipt,
                    "bundle": bundle,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
                );
            } else {
                println!(
                    "Signed '{}' cleanly -> '{}' (output_sha256={}, self_verified=true)",
                    sargs.input.display(),
                    sargs.output.display(),
                    receipt.output_asset_sha256
                );
                println!("Trust disclosure: {}", receipt.trust_disclosure);
            }
            Ok(0)
        }
    }
}

fn cmd_report(action: &ReportCommand) -> Result<u8, EngineError> {
    match action {
        ReportCommand::VerifyBundle {
            path,
            require_signature,
            expected_signer,
            json,
        } => {
            let expected_pem = expected_signer
                .as_ref()
                .map(|p| {
                    read_bytes_bounded_checked(p, 65_536).and_then(|b| {
                        String::from_utf8(b).map_err(|_| {
                            EngineError::InvalidArguments("Expected signer PEM is not UTF-8".into())
                        })
                    })
                })
                .transpose()?;
            let bpol = BundleVerifyPolicy {
                require_signature: *require_signature || expected_pem.is_some(),
                expected_signer_spki_pem: expected_pem,
            };
            let out = verify_evidence_bundle_with_policy(path, &bpol)?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
                );
            } else {
                println!(
                    "Bundle verified={} digest_ok={} policy_ok={} trust={} files={} scope={}",
                    out.all_artifact_hashes_valid,
                    out.report_digest_valid,
                    out.policy_satisfied,
                    out.trust_status,
                    out.verified_files,
                    out.trust_scope
                );
            }
            if !out.all_artifact_hashes_valid
                || !out.report_digest_valid
                || !out.policy_satisfied
                || (out.signature_present && !out.signature_math_valid)
            {
                return Ok(4);
            }
            Ok(0)
        }
        ReportCommand::TrustPolicy {
            anchors,
            research_profile,
            json,
        } => {
            let tp = if *research_profile {
                TrustPolicyConfig::research_only_default(1_765_200_000)
            } else {
                TrustPolicyConfig::explicit_user_default(1_765_200_000)
            };
            let summary = inspect_trust_policy(&tp, anchors.is_some());
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary)
                        .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
                );
            } else {
                println!("Profile: {} ({})", summary.profile, summary.policy_version);
                println!("Mode   : {}", summary.offline_mode);
                println!("Store  : {}", summary.trust_store_provenance);
            }
            Ok(0)
        }
    }
}

fn probe_external_binary(bin: &str) -> (bool, Option<String>) {
    match Command::new(bin).arg("-version").output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(ToString::to_string);
            (true, line)
        }
        _ => (false, None),
    }
}

fn cmd_doctor(args: &DoctorArgs) -> Result<u8, EngineError> {
    let info = RuntimeVersionInfo::default();
    let caps = discover_native_capabilities();
    let models = inspect_local_models(&args.lockfile, &args.workspace_root).ok();
    let (ffmpeg_ok, ffmpeg_ver) = probe_external_binary("ffmpeg");
    let (ffprobe_ok, ffprobe_ver) = probe_external_binary("ffprobe");

    let payload = serde_json::json!({
        "product_version": info.product_version,
        "c2pa_sdk_version": info.c2pa_sdk_version,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "supported_formats": ["jpeg", "png", "mp4"],
        "external_decoders": {
            "ffmpeg_available": ffmpeg_ok,
            "ffmpeg_version": ffmpeg_ver,
            "ffprobe_available": ffprobe_ok,
            "ffprobe_version": ffprobe_ver,
            "gpl_binaries_bundled": false
        },
        "capabilities": caps,
        "models_count": models.as_ref().map_or(0, Vec::len),
        "models_verified_available": models.as_ref().map_or(0, |v| v.iter().filter(|m| m.hash_verified).count()),
        "resource_limits": {
            "default_max_file_bytes": PolicyConfig::default().max_file_bytes,
            "default_max_total_pixels": PolicyConfig::default().max_total_pixels,
            "video_max_duration_secs": VideoBoundsConfig::default().max_duration_secs,
        },
        "privacy_notice": "No environment secrets, private keys, or sensitive filesystem configurations scanned or emitted."
    });

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| EngineError::RuntimeFailure(e.to_string()))?
        );
    } else {
        println!(
            "CRYPTOLENS Doctor v{} ({} / {})",
            info.product_version,
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        println!("External ffmpeg={ffmpeg_ok} ffprobe={ffprobe_ok} (GPL binaries bundled: false)");
        println!(
            "Models locked={} verified_present={}",
            payload["models_count"], payload["models_verified_available"]
        );
        println!("Native CPU: ready | Discrete Hardware GPU: UNVERIFIED");
    }
    Ok(0)
}

fn dispatch(cli: &Cli) -> Result<u8, EngineError> {
    match &cli.command {
        Commands::Inspect(a) => cmd_inspect(a),
        Commands::Verify(a) => cmd_verify(a),
        Commands::Batch(a) => cmd_batch(a),
        Commands::Capabilities(a) => cmd_capabilities(a.json),
        Commands::Models { action } => cmd_models(action),
        Commands::Creator { action } => cmd_creator(action),
        Commands::Report { action } => cmd_report(action),
        Commands::Doctor(a) => cmd_doctor(a),
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            if err.kind() == clap::error::ErrorKind::DisplayHelp
                || err.kind() == clap::error::ErrorKind::DisplayVersion
            {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    match dispatch(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}
