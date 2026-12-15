#![allow(clippy::expect_used)]

use cryptolens_engine::{
    parse_and_validate_bundle_manifest_bytes, parse_and_validate_model_lock_json,
    validate_bundle_rel_path, verify_evidence_bundle, verify_evidence_bundle_with_policy,
    verify_media_contract, write_evidence_bundle, BundleVerifyPolicy, CancellationToken,
    NullProgressSink, VerifyOptions,
};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use proptest::prelude::*;
use std::path::PathBuf;
use zeroize::Zeroizing;

fn clean_pilot_png() -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("datasets")
            .join("pilot")
            .join("assets")
            .join("src_00_clean.png"),
    )
    .expect("read pilot png")
}

proptest! {
    #[test]
    fn proptest_bundle_path_confinement_rejects_traversal_devices_ads_and_bidi(
        cand in prop_oneof![
            "(CON|PRN|AUX|NUL|COM1|LPT9)(\\.json|\\.txt)?",
            "[A-Za-z0-9_]{1,8}:[A-Za-z0-9_]{1,8}",
            "\\.\\./[a-z]{1,8}\\.json",
            "sub\\\\[a-z]{1,8}\\.txt",
            " [a-z]{1,8}\\.json",
            "[a-z]{1,8}\\.",
            "[a-z]{1,8} ",
            "[a-z]{1,4}\u{202E}[a-z]{1,4}\\.txt"
        ]
    ) {
        prop_assert!(
            validate_bundle_rel_path(&cand).is_err(),
            "Dangerous path '{cand}' MUST be rejected"
        );
    }

    #[test]
    fn proptest_bundle_path_accepts_strictly_safe_normalized_names(
        dir in "[a-z0-9_]{1,10}",
        file in "[a-z0-9_]{1,12}",
        ext in prop_oneof![Just("json"), Just("html"), Just("txt")]
    ) {
        let cand = format!("{dir}/{file}.{ext}");
        prop_assert!(validate_bundle_rel_path(&cand).is_ok());
    }

    #[test]
    fn proptest_arbitrary_bundle_manifest_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_and_validate_bundle_manifest_bytes(&data);
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = parse_and_validate_model_lock_json(text);
        }
    }

    #[test]
    fn proptest_arbitrary_filesystem_manifest_bytes_always_fail_closed(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let tmp = std::env::temp_dir().join(format!("bastion_prop_fs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        std::fs::write(tmp.join("bundle_manifest.json"), &data).expect("write");
        if let Ok(out) = verify_evidence_bundle(&tmp) {
            prop_assert!(!out.all_artifact_hashes_valid);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[test]
fn signed_bundle_any_manifest_bitflip_is_caught_fail_closed() {
    let png = clean_pilot_png();
    let rep = verify_media_contract(
        &png,
        Some("png"),
        "pilot.png",
        &VerifyOptions::default(),
        &CancellationToken::new(),
        &mut NullProgressSink,
    )
    .expect("verify");

    let sk = p256::ecdsa::SigningKey::from_slice(&[0x77_u8; 32]).expect("scalar");
    let pem = Zeroizing::new(sk.to_pkcs8_pem(LineEnding::LF).expect("pem").to_string());
    let spki = sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("spki");

    let tmp = std::env::temp_dir().join(format!("bastion_bitflip_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    write_evidence_bundle(&tmp, &rep, &[], Some(&pem)).expect("write signed bundle");

    let orig_man = std::fs::read(tmp.join("bundle_manifest.json")).expect("read manifest");
    let mut man_json: serde_json::Value = serde_json::from_slice(&orig_man).expect("json");
    // Toggle 1 byte inside legal_disclaimer which MUST break canonical_unsigned_bundle_payload signature
    man_json["legal_disclaimer"] = serde_json::Value::String(
        "Cryptographic digest/signature attests strictly to exported report integrity; NOT legal notarization or media truthfulness!".into(),
    );
    std::fs::write(
        tmp.join("bundle_manifest.json"),
        serde_json::to_vec_pretty(&man_json).expect("json"),
    )
    .expect("tamper manifest");

    let pol = BundleVerifyPolicy {
        require_signature: true,
        expected_signer_spki_pem: Some(spki),
    };
    let res = verify_evidence_bundle_with_policy(&tmp, &pol).expect("verify");
    assert!(!res.signature_math_valid);
    assert!(!res.policy_satisfied);
    assert!(!res.all_artifact_hashes_valid);

    let _ = std::fs::remove_dir_all(&tmp);
}
