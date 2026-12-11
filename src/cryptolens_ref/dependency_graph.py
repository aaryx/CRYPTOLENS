"""Bounded cycle-safe Evidence Dependency Graph for corroboration deduplication (M06-T04)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .evidence import EvidenceClass, EvidenceRecord

MAX_GRAPH_NODES = 256
MAX_GRAPH_EDGES = 512
MAX_TRAVERSAL_DEPTH = 32


@dataclass(frozen=True)
class DependencyGraphAnalysis:
    node_count: int
    edge_count: int
    cycle_detected: bool
    missing_dependency_ids: list[str]
    invalid_dependency_ids: list[str]
    shared_ancestor_groups: dict[str, list[str]]
    collapsed_duplicate_evidence: list[str]
    independence_group_by_id: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "cycle_detected": self.cycle_detected,
            "missing_dependency_ids": list(self.missing_dependency_ids),
            "invalid_dependency_ids": list(self.invalid_dependency_ids),
            "shared_ancestor_groups": {k: list(v) for k, v in sorted(self.shared_ancestor_groups.items())},
            "collapsed_duplicate_evidence": list(self.collapsed_duplicate_evidence),
        }


def analyze_evidence_dependencies(records: list[EvidenceRecord]) -> DependencyGraphAnalysis:
    """Build bounded DAG over records, detect cycles/dangling links, and compute independence groups."""
    ordered = sorted(records, key=lambda r: r.evidence_id)
    if len(ordered) > MAX_GRAPH_NODES:
        raise ValueError(f"Evidence graph node count {len(ordered)} exceeds MAX_GRAPH_NODES={MAX_GRAPH_NODES}")

    by_id: dict[str, EvidenceRecord] = {r.evidence_id: r for r in ordered}
    parents_of: dict[str, list[str]] = {}
    missing_ids: set[str] = set()
    invalid_ids: set[str] = set()
    edge_count = 0

    for rec in ordered:
        raw_deps = rec.attributes.get("dependency_ids")
        deps: list[str] = []
        if raw_deps is not None:
            if not isinstance(raw_deps, list):
                invalid_ids.add(f"{rec.evidence_id}:non_list_dependency_ids")
            else:
                for dep in raw_deps:
                    if not isinstance(dep, str) or not dep.strip() or dep == rec.evidence_id:
                        invalid_ids.add(f"{rec.evidence_id}:{dep!r}")
                        continue
                    edge_count += 1
                    if edge_count > MAX_GRAPH_EDGES:
                        raise ValueError(f"Evidence graph edge count exceeds MAX_GRAPH_EDGES={MAX_GRAPH_EDGES}")
                    if dep not in by_id:
                        missing_ids.add(dep)
                    elif dep not in deps:
                        deps.append(dep)
        parents_of[rec.evidence_id] = sorted(deps)

    # 3-color cycle detection over deterministic adjacency
    color: dict[str, int] = {eid: 0 for eid in by_id}  # 0=unvisited, 1=visiting, 2=done
    cycle_detected = False

    def _dfs(node: str, depth: int) -> None:
        nonlocal cycle_detected
        if depth > MAX_TRAVERSAL_DEPTH:
            invalid_ids.add(f"{node}:depth_limit_exceeded")
            return
        color[node] = 1
        for par in parents_of.get(node, []):
            st = color.get(par, 2)
            if st == 1:
                cycle_detected = True
            elif st == 0:
                _dfs(par, depth + 1)
        color[node] = 2

    for eid in by_id:
        if color[eid] == 0:
            _dfs(eid, 0)

    def _root_ancestor(start: str) -> str:
        cur = start
        seen = {start}
        steps = 0
        while steps < MAX_TRAVERSAL_DEPTH:
            pars = parents_of.get(cur, [])
            if not pars:
                break
            nxt = pars[0]
            if nxt in seen:
                break
            seen.add(nxt)
            cur = nxt
            steps += 1
        return cur

    # Compute explicit independence groups
    manifest_ids: dict[str, str] = {}
    for rec in ordered:
        smid = rec.attributes.get("shared_manifest_id")
        if isinstance(smid, str) and smid.strip():
            manifest_ids[rec.evidence_id] = smid.strip()

    ind_group: dict[str, str] = {}
    for rec in ordered:
        eid = rec.evidence_id
        explicit = rec.attributes.get("independence_group")
        if isinstance(explicit, str) and explicit.strip():
            ind_group[eid] = explicit.strip()
            continue
        if eid in manifest_ids:
            ind_group[eid] = manifest_ids[eid]
            continue
        anc_manifest = None
        for par in parents_of.get(eid, []):
            if par in manifest_ids:
                anc_manifest = manifest_ids[par]
                break
        if anc_manifest is not None:
            ind_group[eid] = anc_manifest
            continue
        said = rec.attributes.get("shared_anchor_id")
        if isinstance(said, str) and said.strip():
            ind_group[eid] = f"anchor:{said.strip()}"
            continue
        root = _root_ancestor(eid)
        if root in manifest_ids:
            ind_group[eid] = manifest_ids[root]
        elif root != eid:
            ind_group[eid] = f"dag:{root}"
        elif rec.evidence_class == EvidenceClass.PASSIVE_FORENSIC_PREDICTION and isinstance(rec.attributes.get("model_family"), str):
            ind_group[eid] = f"model:{rec.attributes['model_family']}"
        else:
            ind_group[eid] = f"singleton:{eid}"

    raw_groups: dict[str, list[str]] = {}
    for rec in ordered:
        raw_groups.setdefault(ind_group[rec.evidence_id], []).append(rec.evidence_id)

    shared_groups: dict[str, list[str]] = {}
    collapsed: list[str] = []
    for gname, members in sorted(raw_groups.items()):
        smembers = sorted(members)
        if len(smembers) >= 2 or not gname.startswith(("singleton:", "model:")):
            shared_groups[gname] = smembers
        if len(smembers) >= 2:
            collapsed.extend(smembers[1:])

    return DependencyGraphAnalysis(
        node_count=len(ordered),
        edge_count=edge_count,
        cycle_detected=cycle_detected,
        missing_dependency_ids=sorted(missing_ids),
        invalid_dependency_ids=sorted(invalid_ids),
        shared_ancestor_groups=shared_groups,
        collapsed_duplicate_evidence=sorted(collapsed),
        independence_group_by_id=ind_group,
    )
