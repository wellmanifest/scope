# SPDX-License-Identifier: Apache-2.0
"""Tests for standard/source_pin_audit.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from source_pin_audit import (
    SOURCE_PIN_AUDIT_SCHEMA,
    audit_source_pin_records,
    render_source_pin_audit_markdown,
)

H1 = "a" * 64
H2 = "b" * 64
H3 = "c" * 64
H4 = "d" * 64


def _rec(**overrides: object) -> dict:
    item: dict = {
        "criterion_id": "org/repo/item-1#primary:aaaaaaaaaaaaaaaa",
        "version": 1,
        "criterion_sha256": H1,
        "ref": "org/repo/docs/evidence/PR-1.json",
        "file_sha256": H2,
        "current_sha256": H2,
        "same_pr_as_file": True,
        "fixtures": {
            "fixtures/a.json": {"expected": H3, "observed": H3, "match": True},
        },
        "fixtures_confirmed": True,
    }
    item.update(overrides)
    return item


class SourcePinAuditTests(unittest.TestCase):
    def test_ok_at_merge_and_non_authority_invariants(self) -> None:
        res = audit_source_pin_records([_rec()])
        self.assertEqual(res["schema"], SOURCE_PIN_AUDIT_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "AUDITED")
        self.assertEqual(res["counts"]["ok_at_merge"], 1)
        self.assertEqual(res["counts"]["unique_criterion_ids"], 1)
        self.assertEqual(res["counts"]["unique_file_refs"], 1)
        self.assertEqual(res["counts"]["fixture_checks_total"], 1)
        self.assertEqual(res["counts"]["fixture_checks_matched"], 1)
        self.assertEqual(res["counts"]["fixture_checks_mismatched"], 0)
        self.assertEqual(res["counts"]["accepted_granted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["promotes_accepted"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_file_drift_and_fixture_mismatch_classified_truthfully(self) -> None:
        drifted = _rec(
            criterion_id="org/repo/item-2#primary:bbbbbbbbbbbbbbbb",
            ref="org/repo/docs/evidence/PR-2.json",
            current_sha256=H4,
            fixtures={
                "fixtures/a.json": {"expected": H3, "observed": H4, "match": False},
                "fixtures/b.json": {"expected": H3, "observed": H3, "match": True},
            },
            fixtures_confirmed=False,
        )
        res = audit_source_pin_records([_rec(), drifted])
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "AUDITED")
        self.assertEqual(res["counts"]["ok_at_merge"], 1)
        self.assertEqual(res["counts"]["drift_or_mismatch"], 1)
        self.assertEqual(res["counts"]["fixture_checks_total"], 3)
        self.assertEqual(res["counts"]["fixture_checks_matched"], 2)
        self.assertEqual(res["counts"]["fixture_checks_mismatched"], 1)
        self.assertIn("file_digest_drift", res["findings"])
        self.assertIn("fixture_hash_mismatch", res["findings"])
        self.assertIn("fixtures_unconfirmed", res["findings"])

    def test_require_same_pr_flags_different_pr_source(self) -> None:
        rec = _rec(same_pr_as_file=False)
        relaxed = audit_source_pin_records([rec], require_same_pr=False)
        self.assertEqual(relaxed["records"][0]["classification"], "OK_AT_MERGE")

        strict = audit_source_pin_records([rec], require_same_pr=True)
        self.assertTrue(strict["valid"])
        self.assertEqual(strict["records"][0]["classification"], "DRIFT_OR_MISMATCH")
        self.assertIn("different_pr_source", strict["findings"])

    def test_duplicate_criterion_id_holds(self) -> None:
        rec = _rec()
        res = audit_source_pin_records([rec, dict(rec)])
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertEqual(res["duplicate_criterion_ids"], [rec["criterion_id"]])
        self.assertEqual(res["counts"]["hold_invalid_record"], 1)
        self.assertIn("duplicate_criterion_id", res["findings"])

    def test_empty_and_malformed_records_hold(self) -> None:
        empty = audit_source_pin_records([])
        self.assertFalse(empty["valid"])
        self.assertEqual(empty["status"], "HOLD")
        self.assertIn("empty_or_invalid_records", empty["findings"])

        bad = audit_source_pin_records([{"criterion_id": ""}])
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["status"], "HOLD")
        self.assertIn("missing_or_invalid_record_fields", bad["findings"])

    def test_security_scans_and_non_luhn_id_allowed(self) -> None:
        secret_val = "s" + "k-" + ("A" * 24)
        host_val = "/h" + "ome/alice/src"
        pan_val = "4111" + (" 1111" * 3)
        non_luhn = "12345678901234"

        for bad_ref, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            res = audit_source_pin_records([_rec(ref=bad_ref)])
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "HOLD")
            self.assertIn(expected, res["findings"])

        ok = audit_source_pin_records([_rec(ref=f"org/repo/docs/PR-{non_luhn}.json")])
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["status"], "AUDITED")

    def test_determinism(self) -> None:
        r1 = audit_source_pin_records([_rec()])
        r2 = audit_source_pin_records([_rec()])
        self.assertEqual(r1["report_digest"], r2["report_digest"])

    def test_render_markdown_deterministic_escaping_and_fail_closed(self) -> None:
        report = audit_source_pin_records([_rec()])
        md1 = render_source_pin_audit_markdown(report)
        md2 = render_source_pin_audit_markdown(report)
        self.assertEqual(md1, md2)
        self.assertIn("# Source-Pin Audit", md1)
        self.assertIn("## Records", md1)
        self.assertIn("## Duplicate Criterion IDs", md1)
        self.assertIn("## Findings", md1)
        self.assertIn(report["report_digest"], md1)
        self.assertIn("`OK_AT_MERGE`", md1)
        self.assertIn("`production_gate`: `HOLD`", md1)

        custom = dict(report)
        custom["records"] = [
            {
                **report["records"][0],
                "ref": "docs/a|b\nc.json",
                "findings": ["pin|drift", "note\nline"],
            }
        ]
        escaped = render_source_pin_audit_markdown(custom)
        self.assertIn(r"docs/a\|b c.json", escaped)
        self.assertIn(r"pin\|drift, note line", escaped)
        self.assertNotIn(r"\\|", escaped)

        for bad_schema in ({}, {"schema": "wrong"}):
            with self.assertRaises(ValueError):
                render_source_pin_audit_markdown(bad_schema)

        secret_val = "s" + "k-" + ("D" * 24)
        host_val = "/h" + "ome/dave/file"
        pan_val = "4111" + (" 1111" * 3)
        for bad_val, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, expected):
                render_source_pin_audit_markdown(dict(report, findings=[bad_val]))


if __name__ == "__main__":
    unittest.main()
