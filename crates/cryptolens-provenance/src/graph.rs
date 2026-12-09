use c2pa::Reader;
use cryptolens_types::{ProvenanceEdge, ProvenanceGraph, ProvenanceNode};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const STANDARD_ACTIONS_LABELS: &[&str] = &[
    "c2pa.actions",
    "c2pa.actions.v2",
    "c2pa.hash.data",
    "c2pa.hash.bmff",
    "c2pa.hash.bmff.v2",
    "c2pa.hash.bmff.v3",
    "c2pa.hash.boxes",
    "c2pa.thumbnail.claim",
    "c2pa.thumbnail.claim.jpeg",
    "c2pa.thumbnail.claim.png",
    "c2pa.thumbnail.ingredient",
    "c2pa.thumbnail.ingredient.jpeg",
    "c2pa.thumbnail.ingredient.png",
];

/// Bounded BFS inspection of active & historical manifests (`M02-T07`).
#[must_use]
pub fn build_provenance_graph(
    reader: &Reader,
    max_depth: usize,
    max_nodes: usize,
) -> ProvenanceGraph {
    let active_label = reader.active_label().map(ToString::to_string);
    let manifests = reader.manifests();

    let mut nodes: BTreeMap<String, ProvenanceNode> = BTreeMap::new();
    let mut edges: Vec<ProvenanceEdge> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut truncated = false;
    let mut cycle_detected = false;

    if let Some(root) = &active_label {
        queue.push_back((root.clone(), 0));
    }

    while let Some((label, depth)) = queue.pop_front() {
        if nodes.len() >= max_nodes || depth > max_depth {
            truncated = true;
            continue;
        }
        if !visited.insert(label.clone()) {
            continue;
        }

        let Some(manifest) = manifests.get(&label) else {
            continue;
        };

        let mut declared_actions = Vec::new();
        let mut digital_sources = Vec::new();
        let mut unsupported_assertions = Vec::new();

        for assertion in manifest.assertions() {
            let alabel = assertion.label();
            if alabel.starts_with("c2pa.actions") {
                if let Ok(val) = assertion.to_assertion::<serde_json::Value>() {
                    if let Some(arr) = val.get("actions").and_then(|a| a.as_array()) {
                        for item in arr {
                            if let Some(act) = item.get("action").and_then(|s| s.as_str()) {
                                declared_actions.push(act.to_string());
                            }
                            if let Some(dst) =
                                item.get("digitalSourceType").and_then(|s| s.as_str())
                            {
                                digital_sources.push(dst.to_string());
                            }
                        }
                    }
                }
            } else if !STANDARD_ACTIONS_LABELS.contains(&alabel)
                && !alabel.starts_with("c2pa.ingredient")
                && alabel != "org.cryptolens.spatial.commitment"
                && alabel != "org.cryptolens.spatial.commitment.v1"
            {
                unsupported_assertions.push(alabel.to_string());
            }
        }

        let signer_note = manifest.signature_info().map_or_else(
            || "No signature metadata attached.".to_string(),
            |si| {
                format!(
                    "issuer={} alg={}",
                    si.issuer.as_deref().unwrap_or("unknown"),
                    si.alg.map_or_else(|| "unknown".into(), |a| a.to_string())
                )
            },
        );

        nodes.insert(
            label.clone(),
            ProvenanceNode {
                manifest_label: label.clone(),
                claim_generator: manifest.claim_generator().map(ToString::to_string),
                is_active: Some(label.as_str()) == active_label.as_deref(),
                declared_actions,
                declared_digital_source_types: digital_sources,
                unsupported_assertions,
                signer_trust_note: signer_note,
            },
        );

        for ing in manifest.ingredients() {
            let target_label = ing.active_manifest().map(ToString::to_string);
            let mut val_notes = Vec::new();
            if let Some(statuses) = ing.validation_status() {
                for st in statuses {
                    val_notes.push(format!("{}:{}", st.code(), st.passed()));
                }
            }
            if let Some(vr) = ing.validation_results() {
                if let Some(am) = vr.active_manifest() {
                    for f in am.failure() {
                        val_notes.push(format!("failure:{}", f.code()));
                    }
                    for i in am.informational() {
                        val_notes.push(format!("info:{}", i.code()));
                    }
                }
            }
            let accessible = target_label
                .as_deref()
                .is_some_and(|t| manifests.contains_key(t));
            if let Some(t) = &target_label {
                if visited.contains(t) {
                    cycle_detected = true;
                } else if manifests.contains_key(t) {
                    if depth + 1 > max_depth {
                        truncated = true;
                    } else {
                        queue.push_back((t.clone(), depth + 1));
                    }
                }
            }
            edges.push(ProvenanceEdge {
                from_manifest: label.clone(),
                to_manifest: target_label,
                ingredient_title: ing.title().map(ToString::to_string),
                relationship: format!("{:?}", ing.relationship()),
                ingredient_manifest_accessible: accessible,
                validation_notes: val_notes,
            });
        }
    }

    let mut limitations = vec![
        "Signer-declared editing actions and digitalSourceType assertions reflect creator metadata rather than independent ground truth."
            .to_string(),
    ];
    if edges.iter().any(|e| !e.ingredient_manifest_accessible) {
        limitations.push(
            "One or more referenced historical ingredients lack embedded manifests or original media bytes for direct verification."
                .to_string(),
        );
    }
    if edges
        .iter()
        .any(|e| e.validation_notes.iter().any(|n| n.starts_with("failure:")))
    {
        limitations.push(
            "WARNING: One or more ancestor ingredients carried pre-existing cryptographic/hash validation failures at import time despite a valid outer signature."
                .to_string(),
        );
    }
    if truncated {
        limitations.push(format!(
            "Provenance graph traversal halted at configured limits (max_depth={max_depth}, max_nodes={max_nodes})."
        ));
    }
    if cycle_detected {
        limitations
            .push("Cyclic ingredient manifest reference detected and broken safely.".to_string());
    }

    ProvenanceGraph {
        active_manifest_label: active_label,
        max_depth_limit: max_depth,
        max_nodes_limit: max_nodes,
        truncated,
        cycle_detected,
        nodes,
        edges,
        limitations,
    }
}
