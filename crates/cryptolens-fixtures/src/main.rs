#![forbid(unsafe_code)]

use cryptolens_policy::{
    reconcile, reconcile_v2, schedule_execution, ExecutionProfile, RuntimeResourceLimits,
    SchedulerInputDescriptor, TrustPolicyConfig,
};
use cryptolens_provenance::{
    sign_research_asset, sign_research_asset_with_spatial_commitment, verify_c2pa_asset_bytes,
    verify_candidate_against_c2pa_reference, verify_video_c2pa_bytes, C2paInspectOptions,
    MediaFormat, ResearchSigningInput, SpatialSigningInput,
};
use cryptolens_spatial::{
    build_commitment, canonicalize_image_bytes, generate_selective_proofs, render_spatial_map_png,
    verify_spatial_proof, CanonicalBounds, ProofMode, SpatialProofBundle,
};
use cryptolens_types::{
    canonical_json_string, sha256_prefixed, CryptolensError, EvidenceRecord, ExecutionMode,
    PolicyConfig, RuntimeCapabilityRecord,
};
use cryptolens_video::{
    build_temporal_commitment, inspect_bmff_bytes, verify_temporal_commitment, TemporalFrameDigest,
    TemporalSequenceBundle, VideoBoundsConfig,
};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

fn detect_ext(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
}

fn format_from_path(path: &Path) -> Result<MediaFormat, CryptolensError> {
    match detect_ext(path).as_deref() {
        Some("jpg" | "jpeg") => Ok(MediaFormat::Jpeg),
        Some("png") => Ok(MediaFormat::Png),
        Some("mp4") => Ok(MediaFormat::Mp4),
        other => Err(CryptolensError::UnsupportedFormat(
            other.unwrap_or("unknown").to_string(),
        )),
    }
}

fn find_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn run_verify(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <path>")?;
    let anchors = find_flag(args, "--anchors")
        .map(|p| std::fs::read_to_string(p).map_err(|e| format!("failed reading anchors: {e}")))
        .transpose()?;
    let sidecar = find_flag(args, "--sidecar")
        .map(|p| std::fs::read(p).map_err(|e| format!("failed reading sidecar: {e}")))
        .transpose()?;
    let now_epoch = find_flag(args, "--now-epoch")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|e| format!("invalid --now-epoch: {e}"))
        })
        .transpose()?;
    let research_profile = args.iter().any(|a| a == "--research-profile");

    let bytes = std::fs::read(&input).map_err(|e| format!("failed reading input: {e}"))?;
    let ext = detect_ext(Path::new(&input));
    let policy = PolicyConfig::default();
    let issued_epoch = 1_765_200_000_u64;
    let trust_policy = if research_profile {
        TrustPolicyConfig::research_only_default(issued_epoch)
    } else {
        TrustPolicyConfig::explicit_user_default(issued_epoch)
    };

    let options = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: anchors,
        sidecar_manifest_bytes: sidecar,
        validation_epoch: now_epoch,
        ..C2paInspectOptions::default()
    };

    let out = verify_c2pa_asset_bytes(&bytes, ext.as_deref(), &policy, &trust_policy, &options)
        .map_err(|e| e.to_string())?;
    let json = canonical_json_string(&out).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_sign(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <path>")?;
    let output = find_flag(args, "--output").ok_or("missing --output <path>")?;
    let cert_path = find_flag(args, "--cert").ok_or("missing --cert <pem>")?;
    let key_path = find_flag(args, "--key").ok_or("missing --key <pem>")?;
    let source_type = find_flag(args, "--source-type")
        .unwrap_or_else(|| "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture".into());

    let src_bytes = std::fs::read(&input).map_err(|e| format!("read input failed: {e}"))?;
    let fmt = format_from_path(Path::new(&input)).map_err(|e| e.to_string())?;
    let cert_pem = std::fs::read(&cert_path).map_err(|e| format!("read cert failed: {e}"))?;
    let key_pem = std::fs::read(&key_path).map_err(|e| format!("read key failed: {e}"))?;

    let parent_owned: Option<(Vec<u8>, String, MediaFormat)> =
        if let Some(p) = find_flag(args, "--parent") {
            let pb = std::fs::read(&p).map_err(|e| format!("read parent failed: {e}"))?;
            let pf = format_from_path(Path::new(&p)).map_err(|e| e.to_string())?;
            let title = Path::new(&p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("parent")
                .to_string();
            Some((pb, title, pf))
        } else {
            None
        };

    let signed = sign_research_asset(&ResearchSigningInput {
        source_bytes: &src_bytes,
        format: fmt,
        claim_generator: "CRYPTOLENS_Research_Signer/0.2.0",
        digital_source_type_uri: &source_type,
        cert_chain_pem: &cert_pem,
        private_key_pem: &key_pem,
        parent_ingredient: parent_owned
            .as_ref()
            .map(|(b, t, f)| (b.as_slice(), t.as_str(), *f)),
    })
    .map_err(|e| e.to_string())?;

    std::fs::write(&output, signed).map_err(|e| format!("write output failed: {e}"))?;
    Ok(())
}

fn run_reconcile_json(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <evidence.json>")?;
    let policy_path = find_flag(args, "--policy");
    let raw_records = std::fs::read_to_string(&input).map_err(|e| e.to_string())?;
    let records: Vec<EvidenceRecord> =
        serde_json::from_str(&raw_records).map_err(|e| format!("invalid records JSON: {e}"))?;
    let policy: PolicyConfig = if let Some(pp) = policy_path {
        let ptxt = std::fs::read_to_string(pp).map_err(|e| e.to_string())?;
        serde_json::from_str(&ptxt).map_err(|e| format!("invalid policy JSON: {e}"))?
    } else {
        PolicyConfig::default()
    };

    let report = reconcile(&records, &policy).map_err(|e| e.to_string())?;
    let json = canonical_json_string(&report).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_reconcile_v2_json(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <evidence.json>")?;
    let policy_path = find_flag(args, "--policy");
    let raw_records = std::fs::read_to_string(&input).map_err(|e| e.to_string())?;
    let records: Vec<EvidenceRecord> =
        serde_json::from_str(&raw_records).map_err(|e| format!("invalid records JSON: {e}"))?;
    let policy: PolicyConfig = if let Some(pp) = policy_path {
        let ptxt = std::fs::read_to_string(pp).map_err(|e| e.to_string())?;
        serde_json::from_str(&ptxt).map_err(|e| format!("invalid policy JSON: {e}"))?
    } else {
        PolicyConfig::default()
    };

    let report = reconcile_v2(&records, &policy).map_err(|e| e.to_string())?;
    let json = canonical_json_string(&report).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_bench(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <path>")?;
    let iters = find_flag(args, "--iterations")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(20);
    let anchors = find_flag(args, "--anchors")
        .map(|p| std::fs::read_to_string(p).map_err(|e| e.to_string()))
        .transpose()?;

    let bytes = std::fs::read(&input).map_err(|e| e.to_string())?;
    let ext = detect_ext(Path::new(&input));
    let policy = PolicyConfig::default();
    let tp = TrustPolicyConfig::research_only_default(1_765_200_000);
    let opts = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: anchors,
        ..C2paInspectOptions::default()
    };

    let mut timings_ms = Vec::with_capacity(iters);
    let mut ser_ms = Vec::with_capacity(iters);
    let mut last_summary = String::new();
    for _ in 0..iters {
        let t0 = Instant::now();
        let out = verify_c2pa_asset_bytes(&bytes, ext.as_deref(), &policy, &tp, &opts)
            .map_err(|e| e.to_string())?;
        let dt_verify = t0.elapsed().as_secs_f64() * 1000.0;
        let t1 = Instant::now();
        let _ = canonical_json_string(&out).map_err(|e| e.to_string())?;
        let dt_ser = t1.elapsed().as_secs_f64() * 1000.0;
        last_summary = out.report.primary_summary;
        timings_ms.push(dt_verify);
        ser_ms.push(dt_ser);
    }
    let summary = serde_json::json!({
        "bytes": bytes.len(),
        "iterations": iters,
        "verify_ms": timings_ms,
        "serialize_ms": ser_ms,
        "primary_summary": last_summary,
    });
    println!("{summary}");
    Ok(())
}

fn parse_coords_arg(raw: &str) -> Result<Vec<[u32; 2]>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    raw.split(';')
        .map(|pair| {
            let mut it = pair.split(',');
            let r = it
                .next()
                .ok_or("missing row")?
                .trim()
                .parse::<u32>()
                .map_err(|e| e.to_string())?;
            let c = it
                .next()
                .ok_or("missing col")?
                .trim()
                .parse::<u32>()
                .map_err(|e| e.to_string())?;
            Ok([r, c])
        })
        .collect()
}

fn run_spatial_commit(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <path>")?;
    let tw: u32 = find_flag(args, "--tile-w")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let th: u32 = find_flag(args, "--tile-h")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let mode_str = find_flag(args, "--mode").unwrap_or_else(|| "full".into());
    let coords_raw = find_flag(args, "--coords").unwrap_or_default();

    let bytes = std::fs::read(&input).map_err(|e| e.to_string())?;
    let ext = detect_ext(Path::new(&input));
    let canonical = canonicalize_image_bytes(&bytes, ext.as_deref(), &CanonicalBounds::default())
        .map_err(|e| e.to_string())?;
    let ref_id =
        find_flag(args, "--reference-id").unwrap_or_else(|| sha256_prefixed(&canonical.pixels));

    let bundle = match mode_str.as_str() {
        "root" => {
            let (comm, _) =
                build_commitment(&canonical, &ref_id, tw, th).map_err(|e| e.to_string())?;
            SpatialProofBundle {
                schema_version: "cryptolens.spatial_proof.v1".into(),
                commitment: comm,
                proof_mode: ProofMode::RootOnly,
                leaf_hashes: None,
                selective_proofs: None,
            }
        }
        "selective" => {
            let coords = parse_coords_arg(&coords_raw)?;
            generate_selective_proofs(&canonical, &ref_id, tw, th, &coords)
                .map_err(|e| e.to_string())?
        }
        _ => {
            let (comm, leaves) =
                build_commitment(&canonical, &ref_id, tw, th).map_err(|e| e.to_string())?;
            SpatialProofBundle {
                schema_version: "cryptolens.spatial_proof.v1".into(),
                commitment: comm,
                proof_mode: ProofMode::FullAuthenticatedLeaves,
                leaf_hashes: Some(leaves),
                selective_proofs: None,
            }
        }
    };
    let out = canonical_json_string(&bundle).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn run_spatial_verify(args: &[String]) -> Result<(), String> {
    let cand_path = find_flag(args, "--candidate").ok_or("missing --candidate <path>")?;
    let proof_path = find_flag(args, "--proof").ok_or("missing --proof <json>")?;
    let render_png = find_flag(args, "--render-png");

    let bytes = std::fs::read(&cand_path).map_err(|e| e.to_string())?;
    let ext = detect_ext(Path::new(&cand_path));
    let cand = canonicalize_image_bytes(&bytes, ext.as_deref(), &CanonicalBounds::default())
        .map_err(|e| e.to_string())?;

    let proof_txt = std::fs::read_to_string(&proof_path).map_err(|e| e.to_string())?;
    let bundle: SpatialProofBundle = serde_json::from_str(&proof_txt).map_err(|e| e.to_string())?;
    let map = verify_spatial_proof(&cand, &bundle).map_err(|e| e.to_string())?;
    if let Some(png_out) = render_png {
        let png_bytes = render_spatial_map_png(&map, 8).map_err(|e| e.to_string())?;
        std::fs::write(&png_out, png_bytes).map_err(|e| e.to_string())?;
    }
    let out = canonical_json_string(&map).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn run_spatial_sign(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <path>")?;
    let output = find_flag(args, "--output").ok_or("missing --output <path>")?;
    let proof_out = find_flag(args, "--proof-out").ok_or("missing --proof-out <path>")?;
    let cert_path = find_flag(args, "--cert").ok_or("missing --cert <pem>")?;
    let key_path = find_flag(args, "--key").ok_or("missing --key <pem>")?;
    let tw: u32 = find_flag(args, "--tile-w")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let th: u32 = find_flag(args, "--tile-h")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let embed_leaves = args.iter().any(|a| a == "--embed-leaves");
    let source_type = find_flag(args, "--source-type")
        .unwrap_or_else(|| "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture".into());

    let src_bytes = std::fs::read(&input).map_err(|e| e.to_string())?;
    let fmt = format_from_path(Path::new(&input)).map_err(|e| e.to_string())?;
    let cert_pem = std::fs::read(&cert_path).map_err(|e| e.to_string())?;
    let key_pem = std::fs::read(&key_path).map_err(|e| e.to_string())?;

    let (signed, bundle) = sign_research_asset_with_spatial_commitment(
        &SpatialSigningInput {
            source_bytes: &src_bytes,
            format: fmt,
            claim_generator: "CRYPTOLENS_Spatial_Signer/0.3.0",
            digital_source_type_uri: &source_type,
            cert_chain_pem: &cert_pem,
            private_key_pem: &key_pem,
            tile_w: tw,
            tile_h: th,
            embed_leaves,
        },
        &CanonicalBounds::default(),
    )
    .map_err(|e| e.to_string())?;

    std::fs::write(&output, signed).map_err(|e| e.to_string())?;
    let proof_json = canonical_json_string(&bundle).map_err(|e| e.to_string())?;
    std::fs::write(&proof_out, proof_json).map_err(|e| e.to_string())?;
    Ok(())
}

fn run_spatial_verify_c2pa(args: &[String]) -> Result<(), String> {
    let cand_path = find_flag(args, "--candidate").ok_or("missing --candidate <path>")?;
    let ref_path = find_flag(args, "--reference").ok_or("missing --reference <path>")?;
    let proof_path = find_flag(args, "--proof");
    let anchors = find_flag(args, "--anchors")
        .map(|p| std::fs::read_to_string(p).map_err(|e| e.to_string()))
        .transpose()?;
    let now_epoch = find_flag(args, "--now-epoch").and_then(|s| s.parse::<u64>().ok());
    let issued_epoch = find_flag(args, "--issued-epoch")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1_765_200_000_u64);
    let research_profile = args.iter().any(|a| a == "--research-profile");
    let render_png = find_flag(args, "--render-png");

    let cand_bytes = std::fs::read(&cand_path).map_err(|e| e.to_string())?;
    let ref_bytes = std::fs::read(&ref_path).map_err(|e| e.to_string())?;
    let detached: Option<SpatialProofBundle> = if let Some(pp) = proof_path {
        let ptxt = std::fs::read_to_string(pp).map_err(|e| e.to_string())?;
        Some(serde_json::from_str(&ptxt).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let policy = PolicyConfig::default();
    let trust_policy = if research_profile {
        TrustPolicyConfig::research_only_default(issued_epoch)
    } else {
        TrustPolicyConfig::explicit_user_default(issued_epoch)
    };
    let options = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: anchors,
        validation_epoch: now_epoch,
        ..C2paInspectOptions::default()
    };

    let outcome = verify_candidate_against_c2pa_reference(
        &cand_bytes,
        detect_ext(Path::new(&cand_path)).as_deref(),
        &ref_bytes,
        detect_ext(Path::new(&ref_path)).as_deref(),
        detached.as_ref(),
        &policy,
        &trust_policy,
        &options,
        &CanonicalBounds::default(),
    )
    .map_err(|e| e.to_string())?;

    if let (Some(png_out), Some(ref map)) = (render_png, &outcome.spatial_map) {
        let png_bytes = render_spatial_map_png(map, 8).map_err(|e| e.to_string())?;
        std::fs::write(&png_out, png_bytes).map_err(|e| e.to_string())?;
    }

    let out = canonical_json_string(&outcome).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn run_spatial_bench(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <path>")?;
    let tw: u32 = find_flag(args, "--tile-w")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let th: u32 = find_flag(args, "--tile-h")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let iters: usize = find_flag(args, "--iterations")
        .and_then(|s| s.parse().ok())
        .unwrap_or(15);

    let bytes = std::fs::read(&input).map_err(|e| e.to_string())?;
    let ext = detect_ext(Path::new(&input));
    let bounds = CanonicalBounds::default();

    let canonical_once =
        canonicalize_image_bytes(&bytes, ext.as_deref(), &bounds).map_err(|e| e.to_string())?;
    let ref_id = sha256_prefixed(&canonical_once.pixels);
    let (comm, leaves) =
        build_commitment(&canonical_once, &ref_id, tw, th).map_err(|e| e.to_string())?;
    let full_bundle = SpatialProofBundle {
        schema_version: "cryptolens.spatial_proof.v1".into(),
        commitment: comm,
        proof_mode: ProofMode::FullAuthenticatedLeaves,
        leaf_hashes: Some(leaves),
        selective_proofs: None,
    };

    let mut decode_ms = Vec::with_capacity(iters);
    let mut commit_ms = Vec::with_capacity(iters);
    let mut verify_ms = Vec::with_capacity(iters);
    let mut ser_ms = Vec::with_capacity(iters);

    for _ in 0..iters {
        let t0 = Instant::now();
        let c =
            canonicalize_image_bytes(&bytes, ext.as_deref(), &bounds).map_err(|e| e.to_string())?;
        decode_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        let _ = build_commitment(&c, &ref_id, tw, th).map_err(|e| e.to_string())?;
        commit_ms.push(t1.elapsed().as_secs_f64() * 1000.0);

        let t2 = Instant::now();
        let map = verify_spatial_proof(&c, &full_bundle).map_err(|e| e.to_string())?;
        verify_ms.push(t2.elapsed().as_secs_f64() * 1000.0);

        let t3 = Instant::now();
        let _ = canonical_json_string(&map).map_err(|e| e.to_string())?;
        ser_ms.push(t3.elapsed().as_secs_f64() * 1000.0);
    }

    let full_proof_json = canonical_json_string(&full_bundle).map_err(|e| e.to_string())?;
    let sel_bundle = generate_selective_proofs(&canonical_once, &ref_id, tw, th, &[[0, 0]])
        .map_err(|e| e.to_string())?;
    let sel_proof_json = canonical_json_string(&sel_bundle).map_err(|e| e.to_string())?;

    let summary = serde_json::json!({
        "bytes": bytes.len(),
        "width": canonical_once.width,
        "height": canonical_once.height,
        "tile_w": tw,
        "tile_h": th,
        "tree_size": full_bundle.commitment.tree_size,
        "full_proof_bytes": full_proof_json.len(),
        "selective_1tile_proof_bytes": sel_proof_json.len(),
        "iterations": iters,
        "decode_ms": decode_ms,
        "commit_ms": commit_ms,
        "verify_full_ms": verify_ms,
        "serialize_ms": ser_ms,
    });
    println!("{summary}");
    Ok(())
}

fn run_schedule_plan(args: &[String]) -> Result<(), String> {
    let input_path = find_flag(args, "--input").ok_or("missing --input <json>")?;
    let raw = std::fs::read_to_string(input_path)
        .map_err(|e| format!("failed reading scheduler input JSON: {e}"))?;

    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid scheduler JSON: {e}"))?;
    let profile: ExecutionProfile =
        serde_json::from_value(val.get("profile").cloned().ok_or("missing profile field")?)
            .map_err(|e| format!("invalid profile: {e}"))?;
    let limits: RuntimeResourceLimits = match val.get("limits") {
        Some(v) if !v.is_null() => {
            serde_json::from_value(v.clone()).map_err(|e| format!("invalid limits: {e}"))?
        }
        _ => RuntimeResourceLimits::for_profile(profile),
    };
    let input: SchedulerInputDescriptor =
        serde_json::from_value(val.get("input").cloned().ok_or("missing input field")?)
            .map_err(|e| format!("invalid input descriptor: {e}"))?;
    let capabilities: Vec<RuntimeCapabilityRecord> = serde_json::from_value(
        val.get("capabilities")
            .cloned()
            .ok_or("missing capabilities field")?,
    )
    .map_err(|e| format!("invalid capabilities: {e}"))?;

    let plan =
        schedule_execution(profile, &limits, &input, &capabilities).map_err(|e| e.to_string())?;
    let json = canonical_json_string(&plan).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_inspect_video(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <mp4>")?;
    let bytes = std::fs::read(&input).map_err(|e| format!("failed reading video: {e}"))?;
    let bounds = VideoBoundsConfig::default();
    let out = inspect_bmff_bytes(&bytes, &bounds);
    let json = canonical_json_string(&out).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_verify_video(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <mp4>")?;
    let anchors = find_flag(args, "--anchors")
        .map(|p| std::fs::read_to_string(p).map_err(|e| format!("failed reading anchors: {e}")))
        .transpose()?;
    let sidecar = find_flag(args, "--sidecar")
        .map(|p| std::fs::read(p).map_err(|e| format!("failed reading sidecar: {e}")))
        .transpose()?;
    let now_epoch = find_flag(args, "--now-epoch")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|e| format!("invalid --now-epoch: {e}"))
        })
        .transpose()?;
    let research_profile = args.iter().any(|a| a == "--research-profile");

    let bytes = std::fs::read(&input).map_err(|e| format!("failed reading video: {e}"))?;
    let ext = detect_ext(Path::new(&input));
    let policy = PolicyConfig::default();
    let issued_epoch = 1_765_200_000_u64;
    let trust_policy = if research_profile {
        TrustPolicyConfig::research_only_default(issued_epoch)
    } else {
        TrustPolicyConfig::explicit_user_default(issued_epoch)
    };
    let options = C2paInspectOptions {
        mode: ExecutionMode::OfflineStrict,
        trust_anchors_pem: anchors,
        sidecar_manifest_bytes: sidecar,
        validation_epoch: now_epoch,
        ..C2paInspectOptions::default()
    };

    let out = verify_video_c2pa_bytes(
        &bytes,
        ext.as_deref(),
        &policy,
        &trust_policy,
        &options,
        &VideoBoundsConfig::default(),
    )
    .map_err(|e| e.to_string())?;
    let json = canonical_json_string(&out).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_temporal_commit(args: &[String]) -> Result<(), String> {
    let input = find_flag(args, "--input").ok_or("missing --input <frames.json>")?;
    let seq_id = find_flag(args, "--seq-id").unwrap_or_default();
    let raw = std::fs::read_to_string(&input).map_err(|e| format!("read failed: {e}"))?;
    let frames: Vec<TemporalFrameDigest> =
        serde_json::from_str(&raw).map_err(|e| format!("invalid frame digests JSON: {e}"))?;
    let bundle = build_temporal_commitment(&frames, &seq_id).map_err(|e| e.to_string())?;
    let json = canonical_json_string(&bundle).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_temporal_verify(args: &[String]) -> Result<(), String> {
    let cand_p = find_flag(args, "--candidate").ok_or("missing --candidate <frames.json>")?;
    let bundle_p = find_flag(args, "--bundle").ok_or("missing --bundle <bundle.json>")?;
    let cand_raw = std::fs::read_to_string(&cand_p).map_err(|e| format!("read failed: {e}"))?;
    let bundle_raw = std::fs::read_to_string(&bundle_p).map_err(|e| format!("read failed: {e}"))?;
    let cand: Vec<TemporalFrameDigest> =
        serde_json::from_str(&cand_raw).map_err(|e| format!("invalid candidate JSON: {e}"))?;
    let bundle: TemporalSequenceBundle =
        serde_json::from_str(&bundle_raw).map_err(|e| format!("invalid bundle JSON: {e}"))?;
    let out = verify_temporal_commitment(&cand, &bundle);
    let json = canonical_json_string(&out).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("verify") => run_verify(&args[1..]),
        Some("sign") => run_sign(&args[1..]),
        Some("sign-video") => run_sign(&args[1..]),
        Some("inspect-video") => run_inspect_video(&args[1..]),
        Some("verify-video") => run_verify_video(&args[1..]),
        Some("temporal-commit") => run_temporal_commit(&args[1..]),
        Some("temporal-verify") => run_temporal_verify(&args[1..]),
        Some("reconcile-json") => run_reconcile_json(&args[1..]),
        Some("reconcile-v2-json") => run_reconcile_v2_json(&args[1..]),
        Some("schedule-plan") => run_schedule_plan(&args[1..]),
        Some("bench") => run_bench(&args[1..]),
        Some("spatial-commit") => run_spatial_commit(&args[1..]),
        Some("spatial-verify") => run_spatial_verify(&args[1..]),
        Some("spatial-sign") => run_spatial_sign(&args[1..]),
        Some("spatial-verify-c2pa") => run_spatial_verify_c2pa(&args[1..]),
        Some("spatial-bench") => run_spatial_bench(&args[1..]),
        _ => Err("usage: cryptolens-fixtures <verify|sign|sign-video|inspect-video|verify-video|temporal-commit|temporal-verify|reconcile-json|reconcile-v2-json|schedule-plan|bench|spatial-commit|spatial-verify|spatial-sign|spatial-verify-c2pa|spatial-bench> [flags]".into()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}
