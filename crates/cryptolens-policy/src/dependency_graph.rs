use cryptolens_types::{CryptolensError, EvidenceClass, EvidenceRecord};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_GRAPH_NODES: usize = 256;
pub const MAX_GRAPH_EDGES: usize = 512;
pub const MAX_TRAVERSAL_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphAnalysis {
    pub node_count: usize,
    pub edge_count: usize,
    pub cycle_detected: bool,
    pub missing_dependency_ids: Vec<String>,
    pub invalid_dependency_ids: Vec<String>,
    pub shared_ancestor_groups: BTreeMap<String, Vec<String>>,
    pub collapsed_duplicate_evidence: Vec<String>,
    #[serde(skip)]
    pub independence_group_by_id: BTreeMap<String, String>,
}

fn dfs_cycle(
    node: &str,
    depth: usize,
    parents_of: &BTreeMap<String, Vec<String>>,
    color: &mut BTreeMap<String, u8>,
    cycle_detected: &mut bool,
    invalid_ids: &mut BTreeSet<String>,
) {
    if depth > MAX_TRAVERSAL_DEPTH {
        invalid_ids.insert(format!("{node}:depth_limit_exceeded"));
        return;
    }
    color.insert(node.to_string(), 1);
    if let Some(pars) = parents_of.get(node) {
        for par in pars {
            let st = *color.get(par.as_str()).unwrap_or(&2);
            if st == 1 {
                *cycle_detected = true;
            } else if st == 0 {
                dfs_cycle(
                    par,
                    depth + 1,
                    parents_of,
                    color,
                    cycle_detected,
                    invalid_ids,
                );
            }
        }
    }
    color.insert(node.to_string(), 2);
}

fn root_ancestor(start: &str, parents_of: &BTreeMap<String, Vec<String>>) -> String {
    let mut cur = start.to_string();
    let mut seen = BTreeSet::new();
    seen.insert(cur.clone());
    for _ in 0..MAX_TRAVERSAL_DEPTH {
        let Some(pars) = parents_of.get(cur.as_str()) else {
            break;
        };
        let Some(nxt) = pars.first() else {
            break;
        };
        if !seen.insert(nxt.clone()) {
            break;
        }
        cur = nxt.clone();
    }
    cur
}

pub fn analyze_evidence_dependencies(
    records: &[EvidenceRecord],
) -> Result<DependencyGraphAnalysis, CryptolensError> {
    let mut ordered = records.to_vec();
    ordered.sort_by(|a, b| a.evidence_id.cmp(&b.evidence_id));
    if ordered.len() > MAX_GRAPH_NODES {
        return Err(CryptolensError::GraphLimitExceeded(format!(
            "evidence graph node count {} exceeds MAX_GRAPH_NODES={MAX_GRAPH_NODES}",
            ordered.len()
        )));
    }

    let mut by_id = BTreeMap::new();
    for rec in &ordered {
        by_id.insert(rec.evidence_id.clone(), rec);
    }

    let mut parents_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut missing_ids = BTreeSet::new();
    let mut invalid_ids = BTreeSet::new();
    let mut edge_count: usize = 0;

    for rec in &ordered {
        let mut deps = BTreeSet::new();
        if let Some(raw_deps) = rec.attributes.get("dependency_ids") {
            let Some(arr) = raw_deps.as_array() else {
                invalid_ids.insert(format!("{}:non_list_dependency_ids", rec.evidence_id));
                parents_of.insert(rec.evidence_id.clone(), Vec::new());
                continue;
            };
            for val in arr {
                let Some(dep_str) = val.as_str() else {
                    invalid_ids.insert(format!("{}:{val}", rec.evidence_id));
                    continue;
                };
                if dep_str.trim().is_empty() || dep_str == rec.evidence_id {
                    invalid_ids.insert(format!("{}:'{dep_str}'", rec.evidence_id));
                    continue;
                }
                edge_count = edge_count.checked_add(1).ok_or_else(|| {
                    CryptolensError::GraphLimitExceeded("edge count overflow".into())
                })?;
                if edge_count > MAX_GRAPH_EDGES {
                    return Err(CryptolensError::GraphLimitExceeded(format!(
                        "evidence graph edge count exceeds MAX_GRAPH_EDGES={MAX_GRAPH_EDGES}"
                    )));
                }
                if !by_id.contains_key(dep_str) {
                    missing_ids.insert(dep_str.to_string());
                } else {
                    deps.insert(dep_str.to_string());
                }
            }
        }
        parents_of.insert(rec.evidence_id.clone(), deps.into_iter().collect());
    }

    let mut color: BTreeMap<String, u8> =
        ordered.iter().map(|r| (r.evidence_id.clone(), 0)).collect();
    let mut cycle_detected = false;
    for rec in &ordered {
        if *color.get(&rec.evidence_id).unwrap_or(&2) == 0 {
            dfs_cycle(
                &rec.evidence_id,
                0,
                &parents_of,
                &mut color,
                &mut cycle_detected,
                &mut invalid_ids,
            );
        }
    }

    let mut manifest_ids: BTreeMap<String, String> = BTreeMap::new();
    for rec in &ordered {
        if let Some(smid) = rec
            .attributes
            .get("shared_manifest_id")
            .and_then(|v| v.as_str())
        {
            if !smid.trim().is_empty() {
                manifest_ids.insert(rec.evidence_id.clone(), smid.trim().to_string());
            }
        }
    }

    let mut ind_group: BTreeMap<String, String> = BTreeMap::new();
    for rec in &ordered {
        let eid = &rec.evidence_id;
        if let Some(exp) = rec
            .attributes
            .get("independence_group")
            .and_then(|v| v.as_str())
        {
            if !exp.trim().is_empty() {
                ind_group.insert(eid.clone(), exp.trim().to_string());
                continue;
            }
        }
        if let Some(mid) = manifest_ids.get(eid) {
            ind_group.insert(eid.clone(), mid.clone());
            continue;
        }
        let mut anc_manifest: Option<String> = None;
        if let Some(pars) = parents_of.get(eid) {
            for p in pars {
                if let Some(mid) = manifest_ids.get(p) {
                    anc_manifest = Some(mid.clone());
                    break;
                }
            }
        }
        if let Some(amid) = anc_manifest {
            ind_group.insert(eid.clone(), amid);
            continue;
        }
        if let Some(said) = rec
            .attributes
            .get("shared_anchor_id")
            .and_then(|v| v.as_str())
        {
            if !said.trim().is_empty() {
                ind_group.insert(eid.clone(), format!("anchor:{}", said.trim()));
                continue;
            }
        }
        let root = root_ancestor(eid, &parents_of);
        if let Some(rmid) = manifest_ids.get(&root) {
            ind_group.insert(eid.clone(), rmid.clone());
        } else if root != *eid {
            ind_group.insert(eid.clone(), format!("dag:{root}"));
        } else if rec.evidence_class == EvidenceClass::PassiveForensicPrediction {
            if let Some(mf) = rec.attributes.get("model_family").and_then(|v| v.as_str()) {
                ind_group.insert(eid.clone(), format!("model:{mf}"));
            } else {
                ind_group.insert(eid.clone(), format!("singleton:{eid}"));
            }
        } else {
            ind_group.insert(eid.clone(), format!("singleton:{eid}"));
        }
    }

    let mut raw_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rec in &ordered {
        if let Some(g) = ind_group.get(&rec.evidence_id) {
            raw_groups
                .entry(g.clone())
                .or_default()
                .push(rec.evidence_id.clone());
        }
    }

    let mut shared_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut collapsed = BTreeSet::new();
    for (gname, mut members) in raw_groups {
        members.sort();
        if members.len() >= 2 || (!gname.starts_with("singleton:") && !gname.starts_with("model:"))
        {
            shared_groups.insert(gname, members.clone());
        }
        if members.len() >= 2 {
            for dup in members.iter().skip(1) {
                collapsed.insert(dup.clone());
            }
        }
    }

    Ok(DependencyGraphAnalysis {
        node_count: ordered.len(),
        edge_count,
        cycle_detected,
        missing_dependency_ids: missing_ids.into_iter().collect(),
        invalid_dependency_ids: invalid_ids.into_iter().collect(),
        shared_ancestor_groups: shared_groups,
        collapsed_duplicate_evidence: collapsed.into_iter().collect(),
        independence_group_by_id: ind_group,
    })
}
