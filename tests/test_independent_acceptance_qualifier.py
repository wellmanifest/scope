# SPDX-License-Identifier: Apache-2.0
"""Tests for standard/independent_acceptance_qualifier.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from independent_acceptance_qualifier import (
    INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA,
    qualify_independent_criterion_acceptance,
    render_independent_criterion_acceptance_markdown,
)

H1 = "a" * 64
H2 = "b" * 64
H3 = "c" * 64
H4 = "d" * 64


def _base_candidate(**overrides: object) -> dict:
    item: dict = {
        "criterion_id": "example/pkg/ur-01#primary:aaaaaaaaaaaaaaaa",
        "version": 1,
        "criterion_sha256": H1,
        "file_sha256": H2,
        "current_sha256": H2,
        "scope": "scope://example/pkg",
        "author_actor": "agent:author",
        "fixtures": {
            "tests/fixtures/provenance.json": {
                "expected": H3,
                "observed": H3,
                "match": True,
            }
        },
        "fixtures_confirmed": True,
    }
    item.update(overrides)
    return item


class IndependentAcceptanceQualifierTests(unittest.TestCase):
    def test_code_review_only_never_grants_acceptance(self) -> None:
        item = _base_candidate(
            original_review={
                "review_state": "APPROVED",
                "review_head_match": True,
                "distinct_accounts": True,
                "decision_id_in_review": "D-010-5124",
                "full_criterion_id_in_review": False,
                "full_text_digest_in_review": False,
            }
        )
        res = qualify_independent_criterion_acceptance([item])
        self.assertEqual(res["schema"], INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["results"][0]["classification"], "CODE_REVIEW_ONLY")
        self.assertIn("pr_code_review_not_criterion_acceptance", res["findings"])
        self.assertIs(res["acceptance_granted"], False)
        self.assertIs(res["code_review_grants_acceptance"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_self_merged_and_unreviewed_remain_unknown(self) -> None:
        self_merged = _base_candidate(
            criterion_id="example/pkg/self#primary:1111111111111111",
            self_merged=True,
        )
        unreviewed = _base_candidate(
            criterion_id="example/pkg/unrev#primary:2222222222222222",
        )
        res = qualify_independent_criterion_acceptance([self_merged, unreviewed])
        self.assertTrue(res["valid"])
        self.assertEqual(res["counts"]["unknown_unreviewed_or_self_merged"], 2)
        self.assertIs(res["self_merge_grants_acceptance"], False)
        self.assertIs(res["acceptance_granted"], False)

    def test_full_independent_decision_qualifies_without_granting_acceptance(self) -> None:
        item = _base_candidate(
            independent_decision={
                "reviewer_actor": "human:independent-verifier",
                "decided_at": "2026-12-29T15:30:00Z",
                "outcome": "ACCEPT_CANDIDATE",
                "criterion_id": "example/pkg/ur-01#primary:aaaaaaaaaaaaaaaa",
                "version": 1,
                "criterion_sha256": H1,
                "evidence_sha256": H2,
                "scope": "scope://example/pkg",
                "decision_ref": "decision://verifier/001",
            }
        )
        res = qualify_independent_criterion_acceptance([item])
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(
            res["results"][0]["classification"], "QUALIFIED_INDEPENDENT_DECISION"
        )
        self.assertEqual(res["counts"]["accepted_granted"], 0)
        self.assertIs(res["acceptance_granted"], False)
        self.assertIs(res["grants_execution_authority"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_self_approval_fails_closed(self) -> None:
        item = _base_candidate(
            independent_decision={
                "reviewer_actor": "agent:author",
                "decided_at": "2026-12-29T15:30:00Z",
                "outcome": "ACCEPT_CANDIDATE",
                "criterion_id": "example/pkg/ur-01#primary:aaaaaaaaaaaaaaaa",
                "version": 1,
                "criterion_sha256": H1,
                "evidence_sha256": H2,
                "scope": "scope://example/pkg",
                "decision_ref": "decision://self/001",
            }
        )
        res = qualify_independent_criterion_acceptance([item])
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIn("self_approval_forbidden", res["findings"])

    def test_digest_and_fixture_drift_fail_closed(self) -> None:
        drifted = _base_candidate(current_sha256=H4)
        bad_fixture = _base_candidate(
            criterion_id="example/pkg/fix#primary:3333333333333333",
            fixtures={"f.json": {"expected": H3, "observed": H4, "match": False}},
        )
        res = qualify_independent_criterion_acceptance([drifted, bad_fixture])
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIn("evidence_digest_mismatch", res["findings"])
        self.assertIn("fixture_digest_mismatch", res["findings"])

    def test_decision_pin_mismatch_fails_closed(self) -> None:
        item = _base_candidate(
            independent_decision={
                "reviewer_actor": "human:verifier",
                "decided_at": "2026-12-29T15:30:00Z",
                "outcome": "ACCEPT_CANDIDATE",
                "criterion_id": "example/pkg/ur-01#primary:aaaaaaaaaaaaaaaa",
                "version": 1,
                "criterion_sha256": H4,
                "evidence_sha256": H2,
                "scope": "scope://other/pkg",
                "decision_ref": "decision://verifier/002",
            }
        )
        res = qualify_independent_criterion_acceptance([item])
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIn("decision_text_digest_mismatch", res["findings"])
        self.assertIn("decision_scope_mismatch", res["findings"])

    def test_duplicate_criterion_id_fails_closed(self) -> None:
        item = _base_candidate()
        res = qualify_independent_criterion_acceptance([item, dict(item)])
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertIn("duplicate_criterion_id", res["findings"])

    def test_security_scans_and_non_luhn_id_allowed(self) -> None:
        secret_val = "s" + "k-" + ("A" * 24)
        host_val = "/h" + "ome/alice/secret"
        pan_val = "4111" + (" 1111" * 3)
        non_luhn = "12345678901234"

        for bad_scope, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            res = qualify_independent_criterion_acceptance(
                [_base_candidate(scope=bad_scope)]
            )
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "HOLD")
            self.assertIn(expected, res["findings"])

        ok_res = qualify_independent_criterion_acceptance(
            [_base_candidate(scope=f"scope://org/{non_luhn}", self_merged=True)]
        )
        self.assertTrue(ok_res["valid"])
        self.assertEqual(ok_res["status"], "QUALIFIED")

    def test_determinism_and_empty_input(self) -> None:
        item = _base_candidate(self_merged=True)
        r1 = qualify_independent_criterion_acceptance([item])
        r2 = qualify_independent_criterion_acceptance([item])
        self.assertEqual(r1["report_digest"], r2["report_digest"])

        empty = qualify_independent_criterion_acceptance([])
        self.assertFalse(empty["valid"])
        self.assertEqual(empty["status"], "HOLD")
        self.assertIn("empty_or_invalid_candidates", empty["findings"])

    def test_render_independent_acceptance_markdown_deterministic_and_escaped(self) -> None:
        report = qualify_independent_criterion_acceptance(
            [
                _base_candidate(
                    criterion_id="org/repo/ur-01#primary:aaaaaaaaaaaaaaaa",
                    original_review={
                        "review_state": "APPROVED",
                        "review_head_match": True,
                        "distinct_accounts": True,
                    },
                )
            ]
        )
        report["results"][0]["findings"] = ["note|a\nb"]
        rendered_a = render_independent_criterion_acceptance_markdown(report)
        rendered_b = render_independent_criterion_acceptance_markdown(report)
        self.assertEqual(rendered_a, rendered_b)
        self.assertIn("# Independent Criterion Acceptance Qualification", rendered_a)
        self.assertIn(report["report_digest"], rendered_a)
        self.assertIn("`CODE_REVIEW_ONLY`", rendered_a)
        self.assertIn("`acceptance_granted`: `false`", rendered_a)
        self.assertIn("`production_gate`: `HOLD`", rendered_a)
        self.assertIn(r"note\|a b", rendered_a)

    def test_render_independent_acceptance_markdown_empty_hold_report(self) -> None:
        empty = qualify_independent_criterion_acceptance([])
        rendered = render_independent_criterion_acceptance_markdown(empty)
        self.assertIn("## Candidates\n\n_none_\n", rendered)
        self.assertIn("- `empty_or_invalid_candidates`", rendered)
        self.assertIn("`status`: `HOLD`", rendered)

    def test_render_independent_acceptance_markdown_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_independent_acceptance_schema"):
            render_independent_criterion_acceptance_markdown({"schema": "other/v1"})

        fake_tok = "gh" + "p_" + ("A1b2" * 6)
        with self.assertRaisesRegex(ValueError, "secret_pattern_detected"):
            render_independent_criterion_acceptance_markdown(
                {
                    "schema": INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA,
                    "results": [],
                    "findings": [fake_tok],
                }
            )

        fake_home = "/h" + "ome/alice/"
        with self.assertRaisesRegex(ValueError, "host_path_leak"):
            render_independent_criterion_acceptance_markdown(
                {
                    "schema": INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA,
                    "results": [],
                    "findings": [f"{fake_home}notes"],
                }
            )


if __name__ == "__main__":
    unittest.main()
