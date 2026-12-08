use cryptolens_types::{EvidenceClass, TrustStatus, VerificationStatus};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedStatus {
    pub raw_code: String,
    pub layer: &'static str,
    pub evidence_class: EvidenceClass,
    pub normalized_status: VerificationStatus,
    pub implied_trust: Option<TrustStatus>,
    pub is_known_code: bool,
    pub warning: Option<String>,
}

/// Deterministic, fail-closed mapping from raw `c2pa 0.92.5` status strings
/// onto CRYPTOLENS ontology classes (`docs/specifications/validation-status-mapping.md`).
#[must_use]
pub fn map_validation_code(code: &str, is_failure_bucket: bool) -> MappedStatus {
    match code {
        "claimSignature.validated" => MappedStatus {
            raw_code: code.to_string(),
            layer: "claim_signature",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Valid,
            implied_trust: None,
            is_known_code: true,
            warning: None,
        },
        "claimSignature.mismatch" | "claimSignature.missing" => MappedStatus {
            raw_code: code.to_string(),
            layer: "claim_signature",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Invalid,
            implied_trust: Some(TrustStatus::Untrusted),
            is_known_code: true,
            warning: None,
        },
        "assertion.dataHash.match"
        | "assertion.bmffHash.match"
        | "assertion.boxesHash.match"
        | "assertion.collectionHash.match"
        | "assertion.hashedURI.match"
        | "assertion.accessible" => MappedStatus {
            raw_code: code.to_string(),
            layer: "hard_binding",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Valid,
            implied_trust: None,
            is_known_code: true,
            warning: None,
        },
        "assertion.dataHash.additionalExclusions"
        | "assertion.bmffHash.additionalExclusions"
        | "assertion.boxesHash.additionalExclusions" => MappedStatus {
            raw_code: code.to_string(),
            layer: "hard_binding",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Valid,
            implied_trust: None,
            is_known_code: true,
            warning: Some(
                "Hard binding includes additional exclusion ranges requiring audit.".into(),
            ),
        },
        "assertion.dataHash.mismatch"
        | "assertion.bmffHash.mismatch"
        | "assertion.boxesHash.mismatch"
        | "assertion.collectionHash.mismatch"
        | "assertion.hashedURI.mismatch"
        | "claim.hardBindings.missing"
        | "assertion.multipleHardBindings"
        | "assertion.hardBinding.redacted"
        | "assertion.outsideManifest"
        | "assertion.undeclared"
        | "assertion.notRedacted"
        | "assertion.selfRedacted"
        | "ingredient.hashedURI.mismatch" => MappedStatus {
            raw_code: code.to_string(),
            layer: "hard_binding",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Invalid,
            implied_trust: None,
            is_known_code: true,
            warning: None,
        },
        "claim.malformed"
        | "claim.missing"
        | "claim.multiple"
        | "claim.required.missing"
        | "claim.cbor.invalid"
        | "assertion.cbor.invalid"
        | "assertion.json.invalid"
        | "assertion.required.missing"
        | "assertion.missing"
        | "assertion.action.malformed"
        | "assertion.dataHash.malformed"
        | "assertion.ingredient.malformed"
        | "manifest.compressed.invalid"
        | "manifest.update.invalid"
        | "manifest.update.wrongParents"
        | "manifest.multipleParents"
        | "manifest.timestamp.invalid"
        | "manifest.timestamp.wrongParents"
        | "general.error" => MappedStatus {
            raw_code: code.to_string(),
            layer: "manifest_structure",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Failed,
            implied_trust: Some(TrustStatus::NotApplicable),
            is_known_code: true,
            warning: None,
        },
        "signingCredential.trusted" => MappedStatus {
            raw_code: code.to_string(),
            layer: "pki_trust",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Valid,
            implied_trust: Some(TrustStatus::TrustedVerified),
            is_known_code: true,
            warning: None,
        },
        "signingCredential.untrusted" | "signingCredential.invalid" => MappedStatus {
            raw_code: code.to_string(),
            layer: "pki_trust",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Invalid,
            implied_trust: Some(TrustStatus::Untrusted),
            is_known_code: true,
            warning: None,
        },
        "signingCredential.ocsp.notRevoked" => MappedStatus {
            raw_code: code.to_string(),
            layer: "revocation",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Valid,
            implied_trust: Some(TrustStatus::TrustedVerified),
            is_known_code: true,
            warning: None,
        },
        "signingCredential.ocsp.revoked" => MappedStatus {
            raw_code: code.to_string(),
            layer: "revocation",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Invalid,
            implied_trust: Some(TrustStatus::Revoked),
            is_known_code: true,
            warning: None,
        },
        "signingCredential.ocsp.skipped"
        | "signingCredential.ocsp.inaccessible"
        | "signingCredential.ocsp.unknown" => MappedStatus {
            raw_code: code.to_string(),
            layer: "revocation",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Indeterminate,
            implied_trust: Some(TrustStatus::TrustedOfflineUnchecked),
            is_known_code: true,
            warning: Some(format!("Certificate revocation not verified ({code}).")),
        },
        "signingCredential.expired" | "claimSignature.outsideValidity" => MappedStatus {
            raw_code: code.to_string(),
            layer: "validity_period",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Invalid,
            implied_trust: Some(TrustStatus::Expired),
            is_known_code: true,
            warning: None,
        },
        "claimSignature.insideValidity" | "timeOfSigning.insideValidity" => MappedStatus {
            raw_code: code.to_string(),
            layer: "validity_period",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Valid,
            implied_trust: None,
            is_known_code: true,
            warning: None,
        },
        "timeStamp.trusted" | "timeStamp.validated" => MappedStatus {
            raw_code: code.to_string(),
            layer: "timestamp",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Valid,
            implied_trust: None,
            is_known_code: true,
            warning: None,
        },
        "timeStamp.mismatch"
        | "timeStamp.malformed"
        | "timeStamp.outsideValidity"
        | "timeStamp.untrusted" => MappedStatus {
            raw_code: code.to_string(),
            layer: "timestamp",
            evidence_class: EvidenceClass::TrustPolicyObservation,
            normalized_status: VerificationStatus::Invalid,
            implied_trust: None,
            is_known_code: true,
            warning: Some(format!(
                "Timestamp anomaly reported even if non-fatal to SDK: {code}."
            )),
        },
        "algorithm.unsupported" | "algorithm.deprecated" => MappedStatus {
            raw_code: code.to_string(),
            layer: "crypto_agility",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: VerificationStatus::Unsupported,
            implied_trust: Some(TrustStatus::NotApplicable),
            is_known_code: true,
            warning: None,
        },
        "manifest.inaccessible" | "assertion.inaccessible" | "ingredient.manifest.missing" => {
            MappedStatus {
                raw_code: code.to_string(),
                layer: "availability",
                evidence_class: EvidenceClass::CryptographicFact,
                normalized_status: VerificationStatus::Unavailable,
                implied_trust: Some(TrustStatus::NotApplicable),
                is_known_code: true,
                warning: None,
            }
        }
        "ingredient.manifest.validated"
        | "ingredient.claimSignature.validated"
        | "ingredient.unknownProvenance"
        | "manifest.unknownProvenance"
        | "manifest.unreferenced" => MappedStatus {
            raw_code: code.to_string(),
            layer: "ingredient_or_history",
            evidence_class: EvidenceClass::SignerAssertion,
            normalized_status: if code.contains("unknown") {
                VerificationStatus::Indeterminate
            } else {
                VerificationStatus::Valid
            },
            implied_trust: None,
            is_known_code: true,
            warning: None,
        },
        _ => MappedStatus {
            raw_code: code.to_string(),
            layer: "unrecognized",
            evidence_class: EvidenceClass::CryptographicFact,
            normalized_status: if is_failure_bucket {
                VerificationStatus::Invalid
            } else {
                VerificationStatus::Unsupported
            },
            implied_trust: Some(TrustStatus::Unknown),
            is_known_code: false,
            warning: Some(format!(
                "Unrecognized C2PA validation code '{code}' failed closed."
            )),
        },
    }
}
