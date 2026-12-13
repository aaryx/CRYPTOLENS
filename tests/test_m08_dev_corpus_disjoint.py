"""M08-T18: Regression tests guaranteeing zero Mission 07 source/hash/pHash overlap in Mission 08 dev corpus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
M07_MANIFEST = ROOT / "datasets" / "mission-07" / "dataset-manifest.json"
M08_MANIFEST = ROOT / "datasets" / "mission-08" / "dev-corpus-manifest.json"


def test_m08_dev_corpus_manifest_is_strictly_disjoint_from_m07() -> None:
    if not M08_MANIFEST.exists():
        pytest.skip("M08 dev corpus manifest absent")
    m08 = json.loads(M08_MANIFEST.read_text(encoding="utf-8"))
    assert m08["schema_version"] == "cryptolens.m08_dev_corpus.v1"
    assert m08["summary"]["total_source_clusters"] >= 10
    assert m08["disjointness_check"]["sha256_overlap_count"] == 0
    assert m08["disjointness_check"]["title_overlap_count"] == 0
    assert m08["disjointness_check"]["min_phash_hamming_vs_m07"] > 10

    if M07_MANIFEST.exists():
        m07 = json.loads(M07_MANIFEST.read_text(encoding="utf-8"))
        m07_titles = {c.get("wikimedia_title") for c in m07.get("source_clusters", []) if c.get("wikimedia_title")}
        m07_shas = {c.get("sha256") for c in m07.get("source_clusters", []) if c.get("sha256")}
        m07_phashes = [int(str(c["phash64"]), 16) for c in m07.get("source_clusters", []) if c.get("phash64")]

        for c in m08["source_clusters"]:
            assert c["wikimedia_title"] not in m07_titles
            assert c["sha256"] not in m07_shas
            ph = int(str(c["phash64"]), 16)
            assert all((ph ^ old).bit_count() > 10 for old in m07_phashes)
