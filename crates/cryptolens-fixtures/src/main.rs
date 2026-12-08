#![forbid(unsafe_code)]

use cryptolens_policy::{reconcile, TrustPolicyConfig};
use cryptolens_provenance::{
    sign_research_asset, verify_c2pa_asset_bytes, C2paInspectOptions, MediaFormat,
    ResearchSigningInput,
};
use cryptolens_types::{
    canonical_json_string, CryptolensError, EvidenceRecord, ExecutionMode, PolicyConfig,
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("verify") => run_verify(&args[1..]),
        Some("sign") => run_sign(&args[1..]),
        Some("reconcile-json") => run_reconcile_json(&args[1..]),
        Some("bench") => run_bench(&args[1..]),
        _ => Err("usage: cryptolens-fixtures <verify|sign|reconcile-json|bench> [flags]".into()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}
