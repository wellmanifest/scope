"""Tests for operations/dockuri.json read-only catalog manifest."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from hashlib import sha256

from reference import assert_secret_free  # noqa: E402

MANIFEST_PATH = ROOT / "operations" / "dockuri.json"


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _load_module_from_path(rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(f"scope_manifest_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ScopeDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        assert_secret_free(manifest)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-scope")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 6)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-scope/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertEqual(op["outputSchema"]["type"], "object")

        by_id = {op["id"]: op for op in ops}
        self.assertIn(
            "owner",
            by_id["export_return_receipt"]["inputSchema"]["properties"]["audience"]["enum"],
        )
        for op_id, aud_key in (
            ("build_source_diff", "audience"),
            ("verify_source_diff", "expected_audience"),
        ):
            op = by_id[op_id]
            self.assertIn("gap-reg-source-diff-006", op["tags"])
            self.assertIn(
                "owner",
                op["inputSchema"]["properties"][aud_key]["enum"],
            )
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))

    def test_runtime_refs_resolve_to_callables(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("standard/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")

    def test_criterion_readback_envelope_is_json_invocable_and_never_verifies_caller_json(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(op for op in manifest["operations"] if op["id"] == "criterion_readback")
        self.assertEqual(entry["runtimeRef"], "standard/criterion_readback.py:readback_envelope")
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)

        # Invalid/empty JSON fails closed cleanly without TypeError.
        invalid = fn({}, "2026-12-29T11:00:00Z")
        self.assertEqual(invalid, {"state": "UNKNOWN", "reason": "INVALID_INPUT", "items": []})
        self.assertEqual(set(invalid.keys()), {"state", "reason", "items"})

        # Fully valid synthetic criterion JSON.
        text_hash = sha256(b"Synthetic criterion text").hexdigest()
        valid_criterion = {
            "scope": "scope://github.com/taskinity/python",
            "criterion_id": f"taskinity/python/example#primary:{text_hash[:16]}",
            "criterion_sha256": text_hash,
            "ticket": "PLF-123",
            "ticket_revision": "revision-7",
            "stage": "runtime",
            "policy_sha256": "a" * 64,
            "profile_sha256": "b" * 64,
            "artifact_sha256": "c" * 64,
            "target": "service://github.com/taskinity/python/pilot/web",
            "pull_request": 32,
            "head_sha": "1" * 40,
            "base_sha": "2" * 40,
            "merge_sha": "3" * 40,
            "merged_at": "2026-12-24T09:00:00Z",
            "producers": ["writer", "publisher"],
            "verifiers": ["validator", "inspector"],
            "max_age_seconds": 1800,
        }

        future = fn(valid_criterion, "2026-12-24T08:59:59Z")
        self.assertEqual(future, {"state": "UNKNOWN", "reason": "FUTURE_PUBLICATION", "items": []})

        # Even valid caller JSON NEVER yields VERIFIED or FAILED without trusted readers.
        no_reader = fn(valid_criterion, "2026-12-24T09:04:00Z")
        self.assertEqual(
            no_reader,
            {"state": "UNKNOWN", "reason": "UNTRUSTED_CALLER_JSON_NO_READER", "items": []},
        )

        # Secret literal inside caller JSON fails closed to INVALID_INPUT.
        with_secret = dict(valid_criterion, note="sk-" + ("z" * 24))
        secret_res = fn(with_secret, "2026-12-24T09:04:00Z")
        self.assertEqual(secret_res, {"state": "UNKNOWN", "reason": "INVALID_INPUT", "items": []})


if __name__ == "__main__":
    unittest.main()
