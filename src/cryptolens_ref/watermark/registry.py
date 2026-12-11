"""Offline Local Provenance Registry & C2PA Soft-Binding Recovery (`M04-T08`).

Enforces strict local-only lookup (`zero` network calls), Draft 2020-12 record validation,
anti-overwrite locator guards, path-traversal protection (`CWE-22`), explicit ambiguity
reporting (`IDENTIFIER_AMBIGUOUS`), and independent cryptographic validation of recovered
historical manifests.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema

from .payload import WatermarkPayloadV1, parse_raw_bitstring

REPO_ROOT = Path(__file__).resolve().parents[3]
REG_SCHEMA_PATH = REPO_ROOT / "schemas" / "watermark-registry-record.v1.schema.json"
REGISTRY_INDEX_FILENAME = "registry_index.v1.json"


def _sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class RegistryLookupResult:
    resolution_status: str  # RESOLVED_SINGLE | IDENTIFIER_UNRESOLVED | IDENTIFIER_AMBIGUOUS | CORRUPTED_RECORD
    records: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class RecoveredProvenanceResult:
    recovery_status: str  # RECOVERED_PROVENANCE_VALIDATED | REFERENCE_RECORD_UNTRUSTED | CURRENT_ASSET_BINDING_MISMATCH | REGISTRY_INTEGRITY_FAILED
    reference_sig_valid: bool
    reference_trust_status: str
    reference_validation_codes: tuple[str, ...]
    candidate_matches_reference_bytes: bool
    warnings: tuple[str, ...] = ()


class OfflineProvenanceRegistry:
    """Bounded local JSON index binding short watermark locators to authenticated manifests."""

    def __init__(self, root_dir: Path, max_records: int = 50_000, max_lookup_hits: int = 32) -> None:
        self.root = root_dir.resolve()
        self.index_path = self.root / REGISTRY_INDEX_FILENAME
        self.max_records = max_records
        self.max_lookup_hits = max_lookup_hits
        self._schema = json.loads(REG_SCHEMA_PATH.read_text(encoding="utf-8"))
        self.root.mkdir(parents=True, exist_ok=True)

    def _safe_resolve_relpath(self, relpath: str) -> Path:
        norm = relpath.replace("\\", "/") if isinstance(relpath, str) else ""
        if not relpath or norm.startswith("/") or ":" in norm or ".." in norm.split("/"):
            raise ValueError(f"Path traversal or unsafe absolute path rejected: {relpath!r}")
        resolved = (self.root / relpath).resolve()
        if not resolved.is_relative_to(self.root):
            raise ValueError(f"Path escapes registry root: {relpath!r}")
        return resolved

    def _load_records(self) -> list[dict[str, Any]]:
        if not self.index_path.exists():
            return []
        raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        recs = raw.get("records", [])
        if not isinstance(recs, list) or len(recs) > self.max_records:
            raise ValueError("Corrupted or oversized local registry index")
        return recs

    def _save_records(self, records: list[dict[str, Any]]) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        doc = {"schema_version": "cryptolens.watermark_registry_index.v1", "records": records}
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.index_path)

    @staticmethod
    def _compute_record_digest(body: dict[str, Any]) -> str:
        clone = {k: v for k, v in body.items() if k != "record_sha256"}
        return _sha256_prefixed(_canonical_json_bytes(clone))

    def register_record(
        self,
        *,
        payload: WatermarkPayloadV1,
        watermark_algorithm: str,
        watermark_model_version: str,
        watermark_model_sha256: str,
        reference_asset_sha256: str,
        manifest_relpath: str,
        creator_opt_in: bool,
        spatial_commitment_root: str | None = None,
        spatial_proof_relpath: str | None = None,
        signer_fingerprint_sha256: str | None = None,
        created_at: str | None = None,
        allow_ambiguity_append: bool = False,
    ) -> dict[str, Any]:
        if creator_opt_in is not True:
            raise ValueError("Registry registration requires explicit creator_opt_in=True (INV-WM-08)")

        m_path = self._safe_resolve_relpath(manifest_relpath)
        if not m_path.exists() or not m_path.is_file():
            raise ValueError(f"Referenced manifest file does not exist inside registry: {manifest_relpath!r}")
        manifest_sha256 = _sha256_prefixed(m_path.read_bytes())

        if spatial_proof_relpath is not None:
            sp_path = self._safe_resolve_relpath(spatial_proof_relpath)
            if not sp_path.exists() or not sp_path.is_file():
                raise ValueError(f"Referenced spatial proof file missing: {spatial_proof_relpath!r}")

        records = self._load_records()
        if len(records) >= self.max_records:
            raise ValueError("Registry max_records capacity reached")

        existing = [
            r
            for r in records
            if r["protocol_version"] == payload.protocol_version
            and r["namespace_id"] == payload.namespace_id
            and r["locator_hex"] == payload.locator_hex
        ]
        for ex in existing:
            if (
                ex["reference_asset_sha256"] == reference_asset_sha256
                and ex["manifest_sha256"] == manifest_sha256
            ):
                return ex
            if not allow_ambiguity_append:
                raise ValueError(
                    f"Locator collision / overwrite prevented for ns={payload.namespace_id}, locator={payload.locator_hex}"
                )

        ts = created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_id_material = (
            f"{payload.protocol_version}|{payload.namespace_id}|{payload.locator_hex}|"
            f"{reference_asset_sha256}|{manifest_sha256}|{ts}"
        ).encode("utf-8")
        body: dict[str, Any] = {
            "schema_version": "cryptolens.watermark_registry_record.v1",
            "record_id": _sha256_prefixed(rec_id_material),
            "protocol_version": payload.protocol_version,
            "namespace_id": payload.namespace_id,
            "locator_hex": payload.locator_hex,
            "watermark_algorithm": watermark_algorithm,
            "watermark_model_version": watermark_model_version,
            "watermark_model_sha256": watermark_model_sha256,
            "reference_asset_sha256": reference_asset_sha256,
            "manifest_sha256": manifest_sha256,
            "manifest_relpath": manifest_relpath.replace("\\", "/"),
            "spatial_commitment_root": spatial_commitment_root,
            "spatial_proof_relpath": spatial_proof_relpath.replace("\\", "/") if spatial_proof_relpath else None,
            "signer_fingerprint_sha256": signer_fingerprint_sha256,
            "creator_opt_in": creator_opt_in,
            "created_at": ts,
        }
        body["record_sha256"] = self._compute_record_digest(body)
        jsonschema.Draft202012Validator(self._schema).validate(body)

        records.append(body)
        self._save_records(records)
        return body

    def lookup(self, payload: WatermarkPayloadV1) -> RegistryLookupResult:
        try:
            records = self._load_records()
        except Exception as exc:
            return RegistryLookupResult("CORRUPTED_RECORD", (), (f"Failed reading registry: {exc}",))

        matches: list[dict[str, Any]] = []
        warnings: list[str] = []
        for r in records:
            if (
                r.get("protocol_version") == payload.protocol_version
                and r.get("namespace_id") == payload.namespace_id
                and r.get("locator_hex") == payload.locator_hex
            ):
                try:
                    jsonschema.Draft202012Validator(self._schema).validate(r)
                    if r["record_sha256"] != self._compute_record_digest(r):
                        return RegistryLookupResult(
                            "CORRUPTED_RECORD",
                            (),
                            (f"Record {r.get('record_id')} failed internal integrity SHA-256 check.",),
                        )
                except Exception as exc:
                    return RegistryLookupResult("CORRUPTED_RECORD", (), (f"Malformed registry record: {exc}",))

                matches.append(r)
                if len(matches) >= self.max_lookup_hits:
                    warnings.append(f"Lookup truncated at max_lookup_hits={self.max_lookup_hits}.")
                    break

        if not matches:
            return RegistryLookupResult("IDENTIFIER_UNRESOLVED", (), tuple(warnings))
        if len(matches) > 1:
            return RegistryLookupResult(
                "IDENTIFIER_AMBIGUOUS",
                tuple(matches),
                tuple(warnings) + (f"Multiple ({len(matches)}) registry entries matched locator {payload.locator_hex}.",),
            )
        return RegistryLookupResult("RESOLVED_SINGLE", (matches[0],), tuple(warnings))

    def verify_recovered_record(
        self,
        record: dict[str, Any],
        *,
        candidate_asset_sha256: str,
        trust_anchors_pem: str | None = None,
        expected_payload: WatermarkPayloadV1 | None = None,
        require_signed_soft_binding: bool = True,
    ) -> RecoveredProvenanceResult:
        """Verifies integrity & C2PA signature of a recovered local reference manifest strictly offline."""
        try:
            jsonschema.Draft202012Validator(self._schema).validate(record)
            if record["record_sha256"] != self._compute_record_digest(record):
                return RecoveredProvenanceResult(
                    recovery_status="REGISTRY_INTEGRITY_FAILED",
                    reference_sig_valid=False,
                    reference_trust_status="UNTRUSTED",
                    reference_validation_codes=("registry.recordDigest.mismatch",),
                    candidate_matches_reference_bytes=False,
                    warnings=("Tampered registry record digest detected.",),
                )
            ref_path = self._safe_resolve_relpath(record["manifest_relpath"])
            ref_bytes = ref_path.read_bytes()
            if _sha256_prefixed(ref_bytes) != record["manifest_sha256"]:
                return RecoveredProvenanceResult(
                    recovery_status="REGISTRY_INTEGRITY_FAILED",
                    reference_sig_valid=False,
                    reference_trust_status="UNTRUSTED",
                    reference_validation_codes=("registry.manifestDigest.mismatch",),
                    candidate_matches_reference_bytes=False,
                    warnings=("Stored reference asset/manifest digest mismatch on disk.",),
                )
        except Exception as exc:
            return RecoveredProvenanceResult(
                recovery_status="REGISTRY_INTEGRITY_FAILED",
                reference_sig_valid=False,
                reference_trust_status="UNTRUSTED",
                reference_validation_codes=("registry.ioOrSchema.error",),
                candidate_matches_reference_bytes=False,
                warnings=(str(exc),),
            )

        import c2pa

        ext = ref_path.suffix.lstrip(".").lower() or "png"
        mime = f"image/{'jpeg' if ext in ('jpg', 'jpeg') else 'png'}"
        settings_dict: dict[str, Any] = {
            "version": 1,
            "verify": {
                "verify_after_reading": True,
                "verify_trust": bool(trust_anchors_pem),
                "ocsp_fetch": False,
                "remote_manifest_fetch": False,
            },
        }
        if trust_anchors_pem:
            settings_dict["trust"] = {
                "user_anchors": trust_anchors_pem,
                "trust_config": "1.3.6.1.5.5.7.3.4",
            }
        ctx = c2pa.Context(c2pa.Settings.from_dict(settings_dict))

        import io

        try:
            with c2pa.Reader(mime, io.BytesIO(ref_bytes), context=ctx) as reader:
                store = json.loads(reader.json())
        except Exception as exc:
            return RecoveredProvenanceResult(
                recovery_status="REGISTRY_INTEGRITY_FAILED",
                reference_sig_valid=False,
                reference_trust_status="UNTRUSTED",
                reference_validation_codes=("c2pa.manifest.missingOrMalformed",),
                candidate_matches_reference_bytes=False,
                warnings=(f"Recovered reference manifest could not be parsed by C2PA Reader: {exc}",),
            )

        val_results = store.get("validation_results", {}).get("activeManifest", {})
        failures = [f.get("code", "") for f in val_results.get("failure", []) if isinstance(f, dict)]
        infos = [i.get("code", "") for i in val_results.get("informational", []) if isinstance(i, dict)]
        codes = tuple(failures + infos)

        crypto_fail_prefixes = ("claimSignature.", "assertion.dataHash.", "assertion.hashedURI.")
        has_crypto_fail = any(c.startswith(crypto_fail_prefixes) for c in failures)
        has_untrusted = any("untrusted" in c or "expired" in c or "revoked" in c for c in failures) or not bool(
            trust_anchors_pem
        )
        candidate_matches = candidate_asset_sha256 == record["reference_asset_sha256"]

        if has_crypto_fail:
            return RecoveredProvenanceResult(
                recovery_status="REGISTRY_INTEGRITY_FAILED",
                reference_sig_valid=False,
                reference_trust_status="UNTRUSTED",
                reference_validation_codes=codes,
                candidate_matches_reference_bytes=candidate_matches,
                warnings=("Recovered reference manifest failed C2PA signature or hard-binding validation.",),
            )

        # Verify that the decoded watermark identifier is cryptographically bound inside a signed
        # `c2pa.soft-binding` assertion of the active manifest rather than relying solely on
        # unkeyed local registry metadata (`record_sha256` / `manifest_sha256` are attacker-replaceable).
        active_label = store.get("active_manifest")
        active_manifest = store.get("manifests", {}).get(active_label, {}) if active_label else {}
        sb_assertions = [
            a
            for a in active_manifest.get("assertions", [])
            if isinstance(a, dict) and str(a.get("label", "")).startswith("c2pa.soft-binding")
        ]
        bound_match = False
        saw_parseable_sb = False
        for sb in sb_assertions:
            data = sb.get("data", {})
            if not isinstance(data, dict) or data.get("alg") != record["watermark_algorithm"]:
                continue
            for blk in data.get("blocks", []):
                val = blk.get("value") if isinstance(blk, dict) else None
                if not isinstance(val, str) or "*" not in val:
                    continue
                schema_part, bits_part = val.split("*", 1)
                try:
                    parsed_bound = parse_raw_bitstring(bits_part, int(schema_part))
                except (ValueError, TypeError):
                    continue
                saw_parseable_sb = True
                matches_record = (
                    parsed_bound.protocol_version == record["protocol_version"]
                    and parsed_bound.namespace_id == record["namespace_id"]
                    and parsed_bound.locator_hex == record["locator_hex"]
                )
                matches_expected = expected_payload is None or parsed_bound == expected_payload
                if matches_record and matches_expected:
                    bound_match = True
                    break
            if bound_match:
                break

        if require_signed_soft_binding and not bound_match:
            err_code = (
                "registry.softBinding.locatorMismatch"
                if saw_parseable_sb
                else "registry.softBinding.missingSignedBinding"
            )
            return RecoveredProvenanceResult(
                recovery_status="REGISTRY_INTEGRITY_FAILED",
                reference_sig_valid=False,
                reference_trust_status="UNTRUSTED",
                reference_validation_codes=codes + (err_code,),
                candidate_matches_reference_bytes=candidate_matches,
                warnings=(
                    "Decoded watermark identifier is NOT bound inside signed active C2PA `c2pa.soft-binding` assertions; local unkeyed registry hashes cannot authenticate provenance binding.",
                ),
            )

        if has_untrusted:
            return RecoveredProvenanceResult(
                recovery_status="REFERENCE_RECORD_UNTRUSTED",
                reference_sig_valid=True,
                reference_trust_status="UNTRUSTED",
                reference_validation_codes=codes,
                candidate_matches_reference_bytes=candidate_matches,
                warnings=("Recovered historical manifest signature is valid math, but signer is untrusted under current trust policy.",),
            )
        if not candidate_matches:
            return RecoveredProvenanceResult(
                recovery_status="RECOVERED_PROVENANCE_VALIDATED",
                reference_sig_valid=True,
                reference_trust_status="TRUSTED_OFFLINE_UNCHECKED",
                reference_validation_codes=codes,
                candidate_matches_reference_bytes=False,
                warnings=("Recovered historical provenance validated, but current candidate bytes differ from reference asset (INV-WM-04).",),
            )
        return RecoveredProvenanceResult(
            recovery_status="RECOVERED_PROVENANCE_VALIDATED",
            reference_sig_valid=True,
            reference_trust_status="TRUSTED_OFFLINE_UNCHECKED",
            reference_validation_codes=codes,
            candidate_matches_reference_bytes=True,
            warnings=(),
        )

    def export_bundle(self, dest_json: Path) -> Path:
        records = self._load_records()
        dest_json.write_text(json.dumps({"schema_version": "cryptolens.watermark_registry_index.v1", "records": records}, indent=2, sort_keys=True), encoding="utf-8")
        return dest_json
