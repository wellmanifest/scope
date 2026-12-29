# SPDX-License-Identifier: Apache-2.0
"""Tests for standard/domain_catalog_split.py."""

from __future__ import annotations

import copy
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from domain_catalog_split import (
    DOMAIN_CATALOG_SPLIT_SCHEMA,
    HARD_MAX_OPERATIONS_PER_GROUP,
    _canonical_operation_digest,
    qualify_bounded_domain_catalog_split,
    render_domain_catalog_split_markdown,
)


def _make_op(app: str, idx: int, *, op_id: str | None = None, effects: list[str] | None = None) -> dict:
    resolved_id = op_id or f"op_{idx:03d}"
    return {
        "id": resolved_id,
        "name": resolved_id,
        "uri": f"proc://{app}/{resolved_id.replace('_', '-')}/v1",
        "runtimeRef": f"standard/{app.replace('-', '_')}.py:{resolved_id}",
        "effects": effects if effects is not None else ["pure"],
        "inputSchema": {"type": "object", "additionalProperties": False},
        "outputSchema": {"type": "object", "additionalProperties": False},
    }


def _make_manifest(app: str, count: int, *, start: int = 1) -> dict:
    return {
        "schema": "wellmanifest.dockuri/manifest/v1",
        "app": app,
        "repository": f"https://github.com/example/{app}",
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": False,
        "operations": [_make_op(app, i) for i in range(start, start + count)],
    }


def _make_pin(manifest: dict, op: dict) -> dict:
    effects = sorted(set(op["effects"]))
    digest = _canonical_operation_digest(
        schema=manifest["schema"],
        app=manifest["app"],
        op=op,
        normalized_effects=effects,
    )
    return {
        "schema": manifest["schema"],
        "app": manifest["app"],
        "id": op["id"],
        "name": op["name"],
        "uri": op["uri"],
        "runtimeRef": op["runtimeRef"],
        "effects": effects,
        "operation_digest": digest,
    }


class DomainCatalogSplitTests(unittest.TestCase):
    def test_clean_bounded_split_passes_with_hold_invariants(self) -> None:
        m1 = _make_manifest("alpha-svc", 40)
        m2 = _make_manifest("beta-svc", 25)
        groups = {
            "domain-alpha": [_make_pin(m1, op) for op in m1["operations"]],
            "domain-beta": [_make_pin(m2, op) for op in m2["operations"]],
        }

        res = qualify_bounded_domain_catalog_split([m1, m2], groups)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["schema"], DOMAIN_CATALOG_SPLIT_SCHEMA)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["missing_uris"], [])
        self.assertEqual(res["duplicate_uris"], [])
        self.assertEqual(res["counts"]["source_manifests"], 2)
        self.assertEqual(res["counts"]["source_operations"], 65)
        self.assertEqual(res["counts"]["domain_groups"], 2)
        self.assertEqual(res["counts"]["grouped_operations"], 65)
        self.assertEqual(res["counts"]["unique_grouped_uris"], 65)
        self.assertEqual(res["counts"]["max_group_operations"], 40)
        self.assertEqual(res["counts"]["groups_over_cap"], 0)
        self.assertEqual(res["counts"]["metadata_drifts"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["cap_bypassed"], False)
        self.assertIs(res["new_resolver_created"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")
        self.assertTrue(res["report_digest"].startswith("sha256:"))

    def test_unsplit_65_op_group_fails_closed(self) -> None:
        m = _make_manifest("atlas-lifecycle-policy", 65)
        groups = [
            {
                "group_id": "atlas-lifecycle-policy",
                "operations": copy.deepcopy(m["operations"]),
            }
        ]
        res = qualify_bounded_domain_catalog_split([m], groups)
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIn("group_exceeds_operation_cap", res["findings"])
        self.assertEqual(res["counts"]["groups_over_cap"], 1)
        self.assertEqual(res["counts"]["max_group_operations"], 65)
        self.assertEqual(res["groups"][0]["status"], "HOLD")
        self.assertIs(res["groups"][0]["within_operation_cap"], False)
        self.assertIs(res["cap_bypassed"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_cap_override_above_64_is_rejected(self) -> None:
        m = _make_manifest("atlas-lifecycle-policy", 65)
        groups = {"atlas-lifecycle-policy": copy.deepcopy(m["operations"])}
        res = qualify_bounded_domain_catalog_split(
            [m], groups, max_operations_per_group=HARD_MAX_OPERATIONS_PER_GROUP + 1
        )
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIn("cap_override_forbidden", res["findings"])
        self.assertIn("group_exceeds_operation_cap", res["findings"])
        self.assertIs(res["cap_bypassed"], False)

    def test_missing_uri_is_reported(self) -> None:
        m = _make_manifest("alpha-svc", 3)
        groups = {"g1": [_make_pin(m, m["operations"][0]), _make_pin(m, m["operations"][1])]}
        res = qualify_bounded_domain_catalog_split([m], groups)
        self.assertFalse(res["valid"])
        self.assertIn("missing_operation_uri", res["findings"])
        self.assertEqual(res["missing_uris"], [m["operations"][2]["uri"]])
        self.assertEqual(res["counts"]["missing_uris"], 1)

    def test_duplicate_uri_across_and_within_groups_is_rejected(self) -> None:
        m = _make_manifest("alpha-svc", 2)
        p0 = _make_pin(m, m["operations"][0])
        p1 = _make_pin(m, m["operations"][1])
        groups = {
            "g1": [p0, copy.deepcopy(p0)],
            "g2": [p1, copy.deepcopy(p0)],
        }
        res = qualify_bounded_domain_catalog_split([m], groups)
        self.assertFalse(res["valid"])
        self.assertIn("duplicate_operation_uri", res["findings"])
        self.assertEqual(res["duplicate_uris"], [p0["uri"]])

    def test_bare_id_collision_within_group_is_flagged(self) -> None:
        m1 = _make_manifest("alpha-svc", 1)
        m2 = _make_manifest("beta-svc", 1)
        groups = {"shared": [_make_pin(m1, m1["operations"][0]), _make_pin(m2, m2["operations"][0])]}
        res = qualify_bounded_domain_catalog_split([m1, m2], groups)
        self.assertFalse(res["valid"])
        self.assertIn("bare_id_collision", res["findings"])
        self.assertEqual(res["counts"]["intra_group_bare_id_collisions"], 1)

    def test_metadata_and_digest_drift_are_rejected(self) -> None:
        m = _make_manifest("alpha-svc", 2)
        p0 = _make_pin(m, m["operations"][0])
        p0["runtimeRef"] = "standard/drifted.py:op_001"
        p1 = _make_pin(m, m["operations"][1])
        p1["operation_digest"] = "sha256:" + ("0" * 64)
        res = qualify_bounded_domain_catalog_split([m], {"g1": [p0, p1]})
        self.assertFalse(res["valid"])
        self.assertIn("operation_metadata_drift", res["findings"])
        self.assertEqual(res["counts"]["metadata_drifts"], 2)

    def test_non_read_only_effect_is_rejected(self) -> None:
        m = _make_manifest("alpha-svc", 1)
        m["operations"][0]["effects"] = ["write"]
        groups = {"g1": [copy.deepcopy(m["operations"][0])]}
        res = qualify_bounded_domain_catalog_split([m], groups)
        self.assertFalse(res["valid"])
        self.assertIn("non_read_only_effect", res["findings"])

    def test_secret_host_path_and_luhn_pan_fail_closed_while_non_luhn_passes(self) -> None:
        m = _make_manifest("alpha-svc", 1)
        base_pin = _make_pin(m, m["operations"][0])

        # Non-Luhn numeric ID passes.
        non_luhn_group = {"group-12345678901234": [copy.deepcopy(base_pin)]}
        clean = qualify_bounded_domain_catalog_split([m], non_luhn_group)
        self.assertTrue(clean["valid"], clean["findings"])

        # Secret literal fails closed.
        secret_groups = {"g-" + ("sk-" + "a" * 24): [copy.deepcopy(base_pin)]}
        res_sec = qualify_bounded_domain_catalog_split([m], secret_groups)
        self.assertFalse(res_sec["valid"])
        self.assertIn("secret_pattern_detected", res_sec["findings"])

        # Host path fails closed.
        host_groups = {"g-" + "/ho" + "me/alice/project": [copy.deepcopy(base_pin)]}
        res_path = qualify_bounded_domain_catalog_split([m], host_groups)
        self.assertFalse(res_path["valid"])
        self.assertIn("host_path_leak", res_path["findings"])

        # Luhn-valid test PAN fails closed.
        pan = "4111" + "1111" + "1111" + "1111"
        pan_groups = {f"g-{pan}": [copy.deepcopy(base_pin)]}
        res_pan = qualify_bounded_domain_catalog_split([m], pan_groups)
        self.assertFalse(res_pan["valid"])
        self.assertIn("payment_card_pan_forbidden", res_pan["findings"])

    def test_permutation_invariance(self) -> None:
        m1 = _make_manifest("alpha-svc", 10)
        m2 = _make_manifest("beta-svc", 12)
        m3 = _make_manifest("gamma-svc", 8)
        manifests = [m1, m2, m3]
        groups = [
            {"group_id": "g-alpha", "operations": [_make_pin(m1, op) for op in m1["operations"]]},
            {"group_id": "g-beta", "operations": [_make_pin(m2, op) for op in m2["operations"]]},
            {"group_id": "g-gamma", "operations": [_make_pin(m3, op) for op in m3["operations"]]},
        ]
        baseline = qualify_bounded_domain_catalog_split(manifests, groups)
        self.assertTrue(baseline["valid"])

        rng = random.Random(42)
        shuffled_manifests = copy.deepcopy(manifests)
        rng.shuffle(shuffled_manifests)
        for m in shuffled_manifests:
            rng.shuffle(m["operations"])
        shuffled_groups = copy.deepcopy(groups)
        rng.shuffle(shuffled_groups)
        for g in shuffled_groups:
            rng.shuffle(g["operations"])

        permuted = qualify_bounded_domain_catalog_split(shuffled_manifests, shuffled_groups)
        self.assertEqual(permuted["report_digest"], baseline["report_digest"])
        self.assertEqual(permuted["groups"], baseline["groups"])

    def test_markdown_reads_qualified_group_count_and_preserves_fallback(self) -> None:
        manifest = _make_manifest("alpha-svc", 1)
        pin = _make_pin(manifest, manifest["operations"][0])
        report = qualify_bounded_domain_catalog_split([manifest], {"one": [pin]})
        empty = qualify_bounded_domain_catalog_split([manifest], {})
        self.assertEqual(report["status"], "QUALIFIED")
        self.assertEqual(empty["status"], "HOLD")
        for source, expected in (
            (report, "1"),
            (empty, "0"),
            (dict(report, counts={"domain_groups": 0, "groups": 7}), "0"),
            (dict(report, counts={"groups": 2}), "2"),
            (dict(report, counts={}), "-"),
        ):
            with self.subTest(counts=source["counts"]):
                before = copy.deepcopy(source)
                markdown = render_domain_catalog_split_markdown(source)
                self.assertIn(f" | groups=`{expected}` |", markdown)
                self.assertEqual(source, before)

    def test_render_markdown_deterministic_escaping_and_fail_closed(self) -> None:
        m = _make_manifest("alpha-svc", 2)
        groups = {"g-alpha": [_make_pin(m, op) for op in m["operations"]]}
        report = qualify_bounded_domain_catalog_split([m], groups)
        md1 = render_domain_catalog_split_markdown(report)
        md2 = render_domain_catalog_split_markdown(report)
        self.assertEqual(md1, md2)
        self.assertIn("# Bounded Domain Catalog Split Qualification", md1)
        self.assertIn("## Groups", md1)
        self.assertIn("## Missing URIs", md1)
        self.assertIn("## Duplicate URIs", md1)
        self.assertIn("## Findings", md1)
        self.assertIn(report["report_digest"], md1)
        self.assertIn("`cap_bypassed`: `false`", md1)
        self.assertIn("`production_gate`: `HOLD`", md1)

        custom = dict(report)
        custom["groups"] = [
            {**report["groups"][0], "group_id": "grp|a\nb"},
        ]
        custom["missing_uris"] = ["proc://x|y\nz/v1"]
        escaped = render_domain_catalog_split_markdown(custom)
        self.assertIn(r"grp\|a b", escaped)
        self.assertIn(r"proc://x\|y z/v1", escaped)
        self.assertNotIn(r"\\|", escaped)

        for bad_schema in ({}, {"schema": "wrong"}):
            with self.assertRaises(ValueError):
                render_domain_catalog_split_markdown(bad_schema)

        secret_val = "s" + "k-" + ("F" * 24)
        host_val = "/h" + "ome/frank/file"
        pan_val = "4111" + (" 1111" * 3)
        for bad_val, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, expected):
                render_domain_catalog_split_markdown(dict(report, findings=[bad_val]))


if __name__ == "__main__":
    unittest.main()
