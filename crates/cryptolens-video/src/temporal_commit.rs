use cryptolens_spatial::{compute_merkle_root, format_sha256_prefixed, parse_sha256_prefixed};
use cryptolens_types::{canonical_json_string, sha256_prefixed, CryptolensError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TEMPORAL_PROTOCOL_VERSION: &str = "cryptolens.temporal.merkle.v1";
const TEMPORAL_LEAF_DOMAIN: &[u8] = b"CRYPTOLENS-TEMPORAL-LEAF-V1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalFrameDigest {
    pub frame_index: u32,
    pub pts_us: u64,
    pub duration_us: u64,
    pub width: u32,
    pub height: u32,
    pub frame_rgba8_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalSequenceCommitment {
    pub schema_version: String,
    pub protocol_version: String,
    pub sequence_id: String,
    pub frame_count: u32,
    pub merkle_root: String,
    pub guarantees_decoded_frames_only: bool,
    pub survives_lossy_recompression: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalSequenceBundle {
    pub commitment: TemporalSequenceCommitment,
    pub expected_frames: Vec<TemporalFrameDigest>,
    pub leaf_hashes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalVerificationOutcome {
    pub valid: bool,
    pub matching_frames: u32,
    pub mismatched_frame_indices: Vec<u32>,
    pub ordering_mismatch: bool,
    pub timestamp_mismatch: bool,
    pub count_mismatch: bool,
    pub root_mismatch: bool,
    pub failure_reason: Option<String>,
    pub caveats: Vec<String>,
}

fn hash_temporal_leaf(f: &TemporalFrameDigest) -> Result<[u8; 32], CryptolensError> {
    let pixel_digest = parse_sha256_prefixed(&f.frame_rgba8_sha256).ok_or_else(|| {
        CryptolensError::SerializationError("invalid frame_rgba8_sha256 digest".into())
    })?;
    let mut h = Sha256::new();
    h.update(TEMPORAL_LEAF_DOMAIN);
    h.update(f.frame_index.to_be_bytes());
    h.update(f.pts_us.to_be_bytes());
    h.update(f.duration_us.to_be_bytes());
    h.update(f.width.to_be_bytes());
    h.update(f.height.to_be_bytes());
    h.update(pixel_digest);
    Ok(h.finalize().into())
}

/// Experimental domain-separated sequence Merkle commitment over decoded frame hashes (`M09-T08`).
/// Explicitly non-C2PA experimental protocol; broken immediately by lossy video recompression.
pub fn build_temporal_commitment(
    frames: &[TemporalFrameDigest],
    sequence_id: &str,
) -> Result<TemporalSequenceBundle, CryptolensError> {
    if frames.is_empty() || frames.len() > 18_000 {
        return Err(CryptolensError::BoundsViolation {
            code: "FAILED_TEMPORAL_FRAME_COUNT",
            detail: format!("frame count {} outside 1..=18000", frames.len()),
        });
    }
    let mut raw_leaves = Vec::with_capacity(frames.len());
    let mut leaf_hashes = Vec::with_capacity(frames.len());
    let mut prev_pts: Option<u64> = None;

    for (expected_idx, frame) in frames.iter().enumerate() {
        if frame.frame_index as usize != expected_idx {
            return Err(CryptolensError::PolicyViolation(format!(
                "non-sequential frame_index {} at slot {}",
                frame.frame_index, expected_idx
            )));
        }
        if let Some(prev) = prev_pts {
            if frame.pts_us < prev {
                return Err(CryptolensError::PolicyViolation(format!(
                    "non-monotonic pts_us {} < {}",
                    frame.pts_us, prev
                )));
            }
        }
        prev_pts = Some(frame.pts_us);
        let digest = hash_temporal_leaf(frame)?;
        leaf_hashes.push(format_sha256_prefixed(&digest));
        raw_leaves.push(digest);
    }

    let root = compute_merkle_root(&raw_leaves)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
    let seq_id = if sequence_id.is_empty() {
        sha256_prefixed(canonical_json_string(&frames.to_vec())?.as_bytes())
    } else {
        sequence_id.to_string()
    };

    Ok(TemporalSequenceBundle {
        commitment: TemporalSequenceCommitment {
            schema_version: TEMPORAL_PROTOCOL_VERSION.into(),
            protocol_version: TEMPORAL_PROTOCOL_VERSION.into(),
            sequence_id: seq_id,
            frame_count: frames.len() as u32,
            merkle_root: format_sha256_prefixed(&root),
            guarantees_decoded_frames_only: true,
            survives_lossy_recompression: false,
        },
        expected_frames: frames.to_vec(),
        leaf_hashes,
    })
}

/// Verify decoded candidate frame digests against a temporal commitment bundle.
#[must_use]
pub fn verify_temporal_commitment(
    candidate_frames: &[TemporalFrameDigest],
    bundle: &TemporalSequenceBundle,
) -> TemporalVerificationOutcome {
    let caveats = vec![
        "Experimental non-C2PA temporal commitment: binds exact decoded RGBA8 frame digests, indices, and PTS.".into(),
        "Does not survive lossy video transcoding or benign pixel-format re-encoding.".into(),
    ];

    if bundle.commitment.schema_version != TEMPORAL_PROTOCOL_VERSION
        || bundle.commitment.protocol_version != TEMPORAL_PROTOCOL_VERSION
        || bundle.commitment.frame_count == 0
        || bundle.commitment.frame_count > 18_000
        || bundle.expected_frames.len() != bundle.commitment.frame_count as usize
        || bundle.leaf_hashes.len() != bundle.expected_frames.len()
        || candidate_frames.len() > 18_000
    {
        return TemporalVerificationOutcome {
            valid: false,
            matching_frames: 0,
            mismatched_frame_indices: Vec::new(),
            ordering_mismatch: false,
            timestamp_mismatch: false,
            count_mismatch: true,
            root_mismatch: false,
            failure_reason: Some("FAILED_MALFORMED_TEMPORAL_BUNDLE".into()),
            caveats,
        };
    }

    let mut expected_raw_leaves = Vec::with_capacity(bundle.expected_frames.len());
    let mut prev_exp_pts: Option<u64> = None;
    for (idx, exp) in bundle.expected_frames.iter().enumerate() {
        if exp.frame_index as usize != idx {
            return TemporalVerificationOutcome {
                valid: false,
                matching_frames: 0,
                mismatched_frame_indices: Vec::new(),
                ordering_mismatch: true,
                timestamp_mismatch: false,
                count_mismatch: false,
                root_mismatch: true,
                failure_reason: Some("FAILED_MALFORMED_EXPECTED_FRAME_ORDER".into()),
                caveats,
            };
        }
        if let Some(prev) = prev_exp_pts {
            if exp.pts_us < prev {
                return TemporalVerificationOutcome {
                    valid: false,
                    matching_frames: 0,
                    mismatched_frame_indices: Vec::new(),
                    ordering_mismatch: false,
                    timestamp_mismatch: true,
                    count_mismatch: false,
                    root_mismatch: true,
                    failure_reason: Some("FAILED_NON_MONOTONIC_EXPECTED_PTS".into()),
                    caveats,
                };
            }
        }
        prev_exp_pts = Some(exp.pts_us);
        let Ok(leaf) = hash_temporal_leaf(exp) else {
            return TemporalVerificationOutcome {
                valid: false,
                matching_frames: 0,
                mismatched_frame_indices: Vec::new(),
                ordering_mismatch: false,
                timestamp_mismatch: false,
                count_mismatch: false,
                root_mismatch: true,
                failure_reason: Some("FAILED_MALFORMED_EXPECTED_LEAF".into()),
                caveats,
            };
        };
        if format_sha256_prefixed(&leaf) != bundle.leaf_hashes[idx] {
            return TemporalVerificationOutcome {
                valid: false,
                matching_frames: 0,
                mismatched_frame_indices: Vec::new(),
                ordering_mismatch: false,
                timestamp_mismatch: false,
                count_mismatch: false,
                root_mismatch: true,
                failure_reason: Some("FAILED_LEAF_COMMITMENT_MISMATCH".into()),
                caveats,
            };
        }
        expected_raw_leaves.push(leaf);
    }

    let Ok(recomputed_root) = compute_merkle_root(&expected_raw_leaves) else {
        return TemporalVerificationOutcome {
            valid: false,
            matching_frames: 0,
            mismatched_frame_indices: Vec::new(),
            ordering_mismatch: false,
            timestamp_mismatch: false,
            count_mismatch: false,
            root_mismatch: true,
            failure_reason: Some("FAILED_ROOT_COMPUTATION".into()),
            caveats,
        };
    };
    if format_sha256_prefixed(&recomputed_root) != bundle.commitment.merkle_root {
        return TemporalVerificationOutcome {
            valid: false,
            matching_frames: 0,
            mismatched_frame_indices: Vec::new(),
            ordering_mismatch: false,
            timestamp_mismatch: false,
            count_mismatch: false,
            root_mismatch: true,
            failure_reason: Some("FAILED_TEMPORAL_MERKLE_ROOT_MISMATCH".into()),
            caveats,
        };
    }

    let count_mismatch = candidate_frames.len() != bundle.expected_frames.len();
    let mut matching_frames: u32 = 0;
    let mut mismatched = Vec::new();
    let mut ordering_mismatch = false;
    let mut timestamp_mismatch = false;

    for (idx, exp) in bundle.expected_frames.iter().enumerate() {
        let Some(cand) = candidate_frames.get(idx) else {
            mismatched.push(exp.frame_index);
            continue;
        };
        if cand.frame_index != exp.frame_index {
            ordering_mismatch = true;
        }
        if cand.pts_us != exp.pts_us || cand.duration_us != exp.duration_us {
            timestamp_mismatch = true;
        }
        let Ok(cand_leaf) = hash_temporal_leaf(cand) else {
            mismatched.push(exp.frame_index);
            continue;
        };
        if cand_leaf == expected_raw_leaves[idx] {
            matching_frames = matching_frames.saturating_add(1);
        } else {
            mismatched.push(exp.frame_index);
        }
    }

    let valid =
        !count_mismatch && !ordering_mismatch && !timestamp_mismatch && mismatched.is_empty();
    let failure_reason = if valid {
        None
    } else if ordering_mismatch {
        Some("TEMPORAL_ORDERING_MISMATCH".into())
    } else if timestamp_mismatch {
        Some("TEMPORAL_TIMESTAMP_MISMATCH".into())
    } else if count_mismatch {
        Some("TEMPORAL_FRAME_COUNT_MISMATCH".into())
    } else {
        Some("TEMPORAL_FRAME_DIGEST_MISMATCH".into())
    };

    TemporalVerificationOutcome {
        valid,
        matching_frames,
        mismatched_frame_indices: mismatched,
        ordering_mismatch,
        timestamp_mismatch,
        count_mismatch,
        root_mismatch: false,
        failure_reason,
        caveats,
    }
}
