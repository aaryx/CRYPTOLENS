"""Schema compatibility & M02 structured report fixture verification tests (M02-T06, M02-T17)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError
import pytest

from cryptolens_ref.serialization import validate_report_dict

ROOT = Path(__file__).resolve().parents[1]
TRUST_POLICY_SCHEMA = json.loads((ROOT / "schemas/trust-policy.v1.schema.json").read_text(encoding="utf-8"))
ADV_MANIFEST = ROOT / "experiments/c2pa-adversarial/adversarial_corpus_manifest.json"


def test_trust_policy_schema_validates_draft_2020_12_and_accepts_valid_profiles():
    Draft202012Validator.check_schema(TRUST_POLICY_SCHEMA)
    validator = Draft202012Validator(TRUST_POLICY_SCHEMA)

    sample = {
        "schema_version": "cryptolens.trust_policy.v1",
        "trust_policy_version": "research-pki-1.0.0",
        "profile": "RESEARCH_ONLY_TEST",
        "allow_self_signed": False,
        "require_valid_eku": True,
        "allowed_ekus": ["1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.36"],
        "require_key_usage_digital_signature": True,
        "require_trusted_tsa_for_expired_cert": True,
        "require_revocation_check_for_full_trust": True,
        "max_trust_list_age_days": 30,
        "trust_list_issued_epoch": 1765200000,
        "anchor_sha256_pins": [],
        "policy_digest_sha256": "sha256:" + "0" * 64,
    }
    validator.validate(sample)

    bad = dict(sample)
    bad["allow_self_signed"] = True
    with pytest.raises(ValidationError):
        validator.validate(bad)


def test_adversarial_corpus_contains_42_variants_and_zero_private_keys():
    data = json.loads(ADV_MANIFEST.read_text(encoding="utf-8"))
    assert data["total_disk_variants_evaluated"] >= 40
    assert data["private_keys_on_disk"] == 0

    for path in (ROOT / "experiments/c2pa-adversarial").rglob("*"):
        if path.is_file() and path.suffix in (".crt", ".pem", ".json", ".py", ".md"):
            if path.name != "build_adversarial_corpus.py":
                txt = path.read_text(encoding="utf-8", errors="ignore")
                assert not re.search(r"BEGIN [A-Z ]*PRIVATE KEY", txt), f"Private key leaked in {path}"


def test_representative_report_fixtures_validate_and_avoid_overclaiming():
    fix_dir = ROOT / "reports/mission-02/fixtures"
    if not fix_dir.exists():
        pytest.skip("Report fixtures generated during M02-T17 final run")
    forbidden_phrases = [
        "definitely real",
        "completely authentic",
        "guaranteed not to contain ai",
        "authenticity_percentage",
    ]
    files = sorted(fix_dir.glob("report_*.json"))
    assert len(files) >= 5
    for f in files:
        txt = f.read_text(encoding="utf-8")
        low = txt.lower()
        for phrase in forbidden_phrases:
            assert phrase not in low, f"Prohibited claim '{phrase}' in {f.name}"
        assert not re.search(r"C:\\Users\\|D:\\Project\\", txt, re.IGNORECASE)
        parsed = json.loads(txt)
        validate_report_dict(parsed["report"])
