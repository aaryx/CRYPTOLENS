#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cryptolens")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn cli_help_capabilities_and_doctor_succeed_cleanly() {
    let help = Command::new(cli_bin())
        .arg("--help")
        .output()
        .expect("run help");
    assert!(help.status.success());
    let htxt = String::from_utf8_lossy(&help.stdout);
    assert!(htxt.contains("inspect"));
    assert!(htxt.contains("verify"));
    assert!(htxt.contains("batch"));
    assert!(htxt.contains("creator"));
    assert!(htxt.contains("doctor"));
    assert!(!htxt.contains("audio-deepfake"));

    let caps = Command::new(cli_bin())
        .args(["capabilities", "--json"])
        .output()
        .expect("run capabilities");
    assert_eq!(caps.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&caps.stdout).expect("parse caps JSON");
    assert_eq!(val["network_default"], "offline_strict");
    assert_eq!(val["discrete_hardware_webgpu_verified"], false);

    let doc = Command::new(cli_bin())
        .args([
            "doctor",
            "--lockfile",
            repo_root()
                .join("models")
                .join("model-lock.json")
                .to_str()
                .unwrap(),
            "--workspace-root",
            repo_root().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run doctor");
    assert_eq!(doc.status.code(), Some(0));
    let dval: serde_json::Value = serde_json::from_slice(&doc.stdout).expect("parse doctor JSON");
    assert_eq!(dval["external_decoders"]["gpl_binaries_bundled"], false);
}

#[test]
fn cli_exit_codes_distinguish_args_unsupported_io_and_inconclusive() {
    // 1. Invalid arguments -> exit code 2
    let bad_arg = Command::new(cli_bin())
        .args(["verify", "--profile", "bogus_profile", "foo.png"])
        .output()
        .expect("bad arg");
    assert_eq!(bad_arg.status.code(), Some(2));
    assert!(bad_arg.stdout.is_empty());

    // 2. Missing file -> exit code 4
    let missing = Command::new(cli_bin())
        .args(["inspect", "does_not_exist_12345.png"])
        .output()
        .expect("missing file");
    assert_eq!(missing.status.code(), Some(4));

    // 3. Unsupported format (.webp) -> exit code 3
    let tmp = std::env::temp_dir().join(format!("cryptolens_cli_tdd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let webp_path = tmp.join("bad file with spaces.webp");
    std::fs::write(&webp_path, b"RIFF\x00\x00\x00\x00WEBP").expect("write webp");
    let unsup = Command::new(cli_bin())
        .args(["inspect", webp_path.to_str().unwrap()])
        .output()
        .expect("unsupported webp");
    assert_eq!(unsup.status.code(), Some(3));

    // 4. Unicode + space filename unsigned PNG -> inconclusive C2PA provenance still exits 0!
    let src_png = repo_root()
        .join("datasets")
        .join("pilot")
        .join("assets")
        .join("src_00_clean.png");
    assert!(src_png.exists(), "missing src_00_clean.png");
    let src_mp4 = repo_root()
        .join("experiments")
        .join("video-fixtures")
        .join("sample_signed_research_160x120.mp4");
    assert!(
        src_mp4.exists(),
        "missing sample_signed_research_160x120.mp4"
    );
    let src_ca = repo_root()
        .join("experiments")
        .join("video-fixtures")
        .join("sample_signed_video_public_ca.crt");

    let unicode_dir = tmp.join("cafe\u{0301} space");
    std::fs::create_dir_all(&unicode_dir).expect("mkdir unicode");
    let target_png = unicode_dir.join("probe image.png");
    std::fs::copy(&src_png, &target_png).expect("copy png");

    let bundle_dir = tmp.join("bundle_out");
    let out_html = tmp.join("report.html");
    let ver = Command::new(cli_bin())
        .args([
            "verify",
            target_png.to_str().unwrap(),
            "--json",
            "--html",
            out_html.to_str().unwrap(),
            "--bundle-dir",
            bundle_dir.to_str().unwrap(),
        ])
        .output()
        .expect("verify unsigned png");
    assert_eq!(ver.status.code(), Some(0));
    let vjson: serde_json::Value = serde_json::from_slice(&ver.stdout).expect("json report");
    assert_eq!(vjson["schema_version"], "cryptolens.audit_report.v1.1");
    assert_eq!(vjson["redacted"], true);
    assert_eq!(vjson["media"]["source_label"], "probe image.png");
    assert_eq!(
        vjson["temporal_forensics"]["calibrated_video_score"],
        serde_json::Value::Null
    );

    let bun = Command::new(cli_bin())
        .args([
            "report",
            "verify-bundle",
            bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("verify bundle");
    assert_eq!(bun.status.code(), Some(0));

    // Verify signed MP4 video CLI path
    let mp4_ver = Command::new(cli_bin())
        .args([
            "verify",
            src_mp4.to_str().unwrap(),
            "--anchors",
            src_ca.to_str().unwrap(),
            "--research-profile",
            "--json",
        ])
        .output()
        .expect("verify signed mp4");
    assert_eq!(mp4_ver.status.code(), Some(0));
    let mp4_json: serde_json::Value = serde_json::from_slice(&mp4_ver.stdout).expect("mp4 json");
    assert_eq!(mp4_json["media"]["media_type"], "video");
    assert_eq!(
        mp4_json["cryptographic_provenance"]["manifest_present"],
        true
    );

    // 5. Batch verification over dedicated media input directory without copying media
    let batch_in = tmp.join("batch_in");
    std::fs::create_dir_all(batch_in.join("nested")).expect("mkdir batch_in");
    std::fs::copy(&src_png, batch_in.join("a.png")).expect("copy a.png");
    std::fs::copy(&src_mp4, batch_in.join("nested").join("clip.mp4")).expect("copy clip.mp4");

    let no_rec = Command::new(cli_bin())
        .args(["batch", batch_in.to_str().unwrap()])
        .output()
        .expect("batch no rec");
    assert_eq!(no_rec.status.code(), Some(2));

    let batch_out = tmp.join("batch_reports");
    let csv_out = tmp.join("batch.csv");
    let rec_ok = Command::new(cli_bin())
        .args([
            "batch",
            batch_in.to_str().unwrap(),
            "--recursive",
            "--out-dir",
            batch_out.to_str().unwrap(),
            "--csv",
            csv_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("batch recursive");
    assert_eq!(rec_ok.status.code(), Some(0));
    let bsum: serde_json::Value = serde_json::from_slice(&rec_ok.stdout).expect("batch json");
    assert_eq!(bsum["processed"].as_u64(), Some(2));
    assert!(csv_out.exists());
    for entry in std::fs::read_dir(&batch_out).expect("read batch_out") {
        let p = entry.expect("entry").path();
        assert_eq!(p.extension().and_then(|s| s.to_str()), Some("json"));
    }

    // 6. Models provisioning must reject modified ONNX SHA-256 and research-only models
    let fake_onnx = tmp.join("fake_decoder.onnx");
    std::fs::write(&fake_onnx, b"tampered onnx bytes").expect("write fake onnx");
    let prov_bad = Command::new(cli_bin())
        .args([
            "models",
            "provision",
            "--model-id",
            "trustmark-q-decoder",
            "--file",
            fake_onnx.to_str().unwrap(),
            "--lockfile",
            repo_root()
                .join("models")
                .join("model-lock.json")
                .to_str()
                .unwrap(),
            "--workspace-root",
            tmp.to_str().unwrap(),
        ])
        .output()
        .expect("provision wrong hash");
    assert_eq!(prov_bad.status.code(), Some(4));

    let prov_nc = Command::new(cli_bin())
        .args([
            "models",
            "provision",
            "--model-id",
            "trufor-research-v1",
            "--file",
            fake_onnx.to_str().unwrap(),
            "--lockfile",
            repo_root()
                .join("models")
                .join("model-lock.json")
                .to_str()
                .unwrap(),
            "--workspace-root",
            tmp.to_str().unwrap(),
        ])
        .output()
        .expect("provision restricted trufor");
    assert_eq!(prov_nc.status.code(), Some(4));

    // 7. --fail-on-integrity-violation exit code 6 + verify-bundle tampered exit code 4
    let signed_jpg = repo_root()
        .join("datasets")
        .join("pilot")
        .join("assets")
        .join("src_00_c2pa_signed.jpg");
    let mut bad_jpg = std::fs::read(&signed_jpg).expect("read signed jpg");
    let tail = bad_jpg.len() - 20;
    bad_jpg[tail] ^= 0x55;
    let bad_jpg_path = tmp.join("tampered_signed.jpg");
    std::fs::write(&bad_jpg_path, &bad_jpg).expect("write tampered jpg");
    let fail_int = Command::new(cli_bin())
        .args([
            "verify",
            bad_jpg_path.to_str().unwrap(),
            "--fail-on-integrity-violation",
            "--json",
        ])
        .output()
        .expect("fail-on-integrity-violation");
    assert_eq!(fail_int.status.code(), Some(6));

    let bdir = tmp.join("cli_bundle");
    let ver_bundle = Command::new(cli_bin())
        .args([
            "verify",
            src_png.to_str().unwrap(),
            "--bundle-dir",
            bdir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("verify with bundle-dir");
    assert_eq!(ver_bundle.status.code(), Some(0));
    let vb_ok = Command::new(cli_bin())
        .args(["report", "verify-bundle", bdir.to_str().unwrap(), "--json"])
        .output()
        .expect("verify-bundle ok");
    assert_eq!(vb_ok.status.code(), Some(0));

    // Must reject an INTACT unsigned bundle when --require-signature is requested
    let vb_sig_req = Command::new(cli_bin())
        .args([
            "report",
            "verify-bundle",
            bdir.to_str().unwrap(),
            "--require-signature",
            "--json",
        ])
        .output()
        .expect("verify-bundle require-signature on intact unsigned");
    assert_eq!(vb_sig_req.status.code(), Some(4));

    let html_p = bdir.join("audit_report.html");
    let mut html_bytes = std::fs::read(&html_p).expect("read bundle html");
    html_bytes[12] ^= 0x01;
    std::fs::write(&html_p, &html_bytes).expect("tamper bundle html");
    let vb_bad = Command::new(cli_bin())
        .args(["report", "verify-bundle", bdir.to_str().unwrap(), "--json"])
        .output()
        .expect("verify-bundle tampered");
    assert_eq!(vb_bad.status.code(), Some(4));

    let _ = std::fs::remove_dir_all(&tmp);
}
