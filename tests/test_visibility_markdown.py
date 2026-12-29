# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.visibility_markdown.render_visibility_policy_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from visibility_markdown import render_visibility_policy_markdown  # noqa: E402


def _sample_policy() -> dict[str, object]:
    return {
        "schema": "wellmanifest.scope/visibility/v1",
        "scope": "scope://github.com/org/demo",
        "fields": {
            "secret_note": [],
            "title": ["client", "contractor"],
            "budget": ["contractor"],
        },
    }


class VisibilityMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_sorted_policy_markdown(self) -> None:
        policy = _sample_policy()
        rendered = render_visibility_policy_markdown(policy)
        self.assertEqual(rendered, render_visibility_policy_markdown(policy))
        self.assertIn("# Scope Visibility Policy", rendered)
        self.assertIn("- `scope`: `scope://github.com/org/demo`", rendered)
        self.assertIn("- `field_count`: `3`", rendered)
        self.assertIn("| `budget` | `contractor` |", rendered)
        self.assertIn("| `secret_note` | _owner-only_ |", rendered)
        self.assertIn("| `title` | `client`, `contractor` |", rendered)
        self.assertLess(rendered.index("`budget`"), rendered.index("`secret_note`"))
        self.assertLess(rendered.index("`secret_note`"), rendered.index("`title`"))
        self.assertIn("`production_gate`: `HOLD`", rendered)

    def test_rejects_invalid_policies(self) -> None:
        invalid_cases = (
            {"schema": "wrong"},
            {
                "schema": "wellmanifest.scope/visibility/v1",
                "scope": "scope://github.com/org/demo",
                "fields": {},
            },
            {
                "schema": "wellmanifest.scope/visibility/v1",
                "scope": "scope://github.com/org/demo",
                "fields": {"title": ["client", "client"]},
            },
            {
                "schema": "wellmanifest.scope/visibility/v1",
                "scope": "scope://github.com/org/demo",
                "fields": {"title": ["unknown_audience"]},
            },
            {
                "schema": "wellmanifest.scope/visibility/v1",
                "scope": "scope://github.com/org/demo",
                "fields": {"bad field!": ["client"]},
            },
        )
        for bad in invalid_cases:
            with self.assertRaises(ValueError):
                render_visibility_policy_markdown(bad)

    def test_rejects_hygiene_violations(self) -> None:
        cases = (
            ("/h" + "ome/alice/private", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        )
        for bad_scope, expected_code in cases:
            policy = _sample_policy()
            policy["scope"] = bad_scope
            with self.assertRaisesRegex(ValueError, expected_code):
                render_visibility_policy_markdown(policy)


if __name__ == "__main__":
    unittest.main()
