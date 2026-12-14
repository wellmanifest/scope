"""Verify compatibility between wellmanifest.registry/projection/v1 and wellmanifest/scope catalogs."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from reference import ScopeError, assert_secret_free, parse_service_ref  # noqa: E402


def _transform_projection_to_scope_catalog(proj_path: Path, sidecar_path: Path) -> dict:
    raw = proj_path.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    meta = json.loads(sidecar_path.read_text(encoding="utf-8"))

    if doc.get("schema") != "wellmanifest.registry/projection/v1":
        raise ValueError("REG-SCHEMA-001: unexpected projection schema")
    if doc.get("authority") != "catalog_only_no_execution_grant" or doc.get("grants_execution_authority") is not False:
        raise ValueError("REG-AUTH-001: projection cannot grant execution authority")
    actual_sha = f"sha256:{hashlib.sha256(raw).hexdigest()}"
    if meta.get("artifactSha256") != actual_sha:
        raise ValueError("REG-DRIFT-001: artifactSha256 mismatch")
    if meta.get("specSha256") != doc.get("spec_sha256"):
        raise ValueError("REG-DRIFT-002: specSha256 mismatch")

    services = []
    for entry in doc["entries"]:
        ref = parse_service_ref(entry["scope_uri"])
        assert_secret_free(entry)
        services.append(
            {
                "reference": str(ref),
                "kind": entry.get("kind", "http"),
                "endpoint": entry["endpoint_url"],
                "description": entry.get("desc", ""),
            }
        )
    catalog = {"schema": doc["target_schema"], "services": services}
    assert_secret_free(catalog)
    return catalog


def _write_scope_projection(base: Path, *, tamper: bool = False, override_auth: bool = False, inline_secret: bool = False) -> tuple[Path, Path]:
    spec_sha = "sha256:" + ("b" * 64)
    entry = {
        "id": "vm-01-llm",
        "scope_uri": "service://twinerd.com/heyasa/llm-pool/vm-01/llm",
        "kind": "llm-openai",
        "endpoint_url": "http://127.0.0.1:8000/v1",
        "desc": "Scoped workspace LLM service",
    }
    if inline_secret:
        entry["api_token"] = "secret-value"
    proj = {
        "schema": "wellmanifest.registry/projection/v1",
        "target_schema": "wellmanifest.scope/service-catalog/v1",
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": not override_auth and False or override_auth,
        "spec_sha256": spec_sha,
        "entries": [entry],
    }
    proj_path = base / "soa-services.json"
    raw = (json.dumps(proj, indent=2) + "\n").encode("utf-8")
    proj_path.write_bytes(raw)
    meta = {
        "schema": "wellmanifest.registry/sidecar/v1",
        "artifactSha256": f"sha256:{hashlib.sha256(raw).hexdigest()}",
        "specSha256": spec_sha,
    }
    if tamper:
        proj_path.write_bytes(raw + b" ")
    meta_path = base / "soa-services.json.meta.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return proj_path, meta_path


class ScopeRegistryProjectionCompatTests(unittest.TestCase):
    def test_valid_projection_transforms_to_service_catalog_v1(self) -> None:
        schema = json.loads((ROOT / "schemas" / "service-catalog.schema.json").read_text(encoding="utf-8"))
        allowed_schemas = set(schema["properties"]["schema"]["enum"])
        allowed_kinds = set(schema["properties"]["services"]["items"]["properties"]["kind"]["enum"])
        required_svc = set(schema["properties"]["services"]["items"]["required"])

        with tempfile.TemporaryDirectory() as tmp:
            p, m = _write_scope_projection(Path(tmp))
            catalog = _transform_projection_to_scope_catalog(p, m)
            self.assertIn(catalog["schema"], allowed_schemas)
            self.assertEqual(1, len(catalog["services"]))
            svc = catalog["services"][0]
            self.assertTrue(required_svc.issubset(svc.keys()))
            self.assertIn(svc["kind"], allowed_kinds)

    def test_fail_closed_on_tamper_authority_and_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("drift", "auth", "secret"):
                (root / name).mkdir()
            dp, dm = _write_scope_projection(root / "drift", tamper=True)
            with self.assertRaisesRegex(ValueError, "REG-DRIFT-001"):
                _transform_projection_to_scope_catalog(dp, dm)

            ap, am = _write_scope_projection(root / "auth", override_auth=True)
            with self.assertRaisesRegex(ValueError, "REG-AUTH-001"):
                _transform_projection_to_scope_catalog(ap, am)

            sp, sm = _write_scope_projection(root / "secret", inline_secret=True)
            with self.assertRaises(ScopeError) as ctx:
                _transform_projection_to_scope_catalog(sp, sm)
            self.assertEqual("SCOPE-SECRET-001", ctx.exception.code)


if __name__ == "__main__":
    unittest.main()
