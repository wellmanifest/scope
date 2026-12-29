# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.export_check_markdown.render_export_check_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from export_check_markdown import render_export_check_markdown  # noqa: E402


def _visibility() -> dict[str, object]:
    return {
        "schema": "wellmanifest.scope/visibility/v1",
        "scope": "scope://github.com/org/demo",
        "fields": {
            "title": ["client", "contractor"],
            "budget": ["contractor"],
            "internal": [],
        },
    }


def _export(data: dict[str, object], *, audience: str = "client", scope: str = "scope://github.com/org/demo") -> dict[str, object]:
    return {
        "schema": "wellmanifest.scope/export/v1",
        "scope": scope,
        "audience": audience,
        "grant_id": "grant-check-001",
        "data": data,
    }


class ExportCheckMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_pass_markdown(self) -> None:
        exp = _export({"title": "Visible"})
        vis = _visibility()
        rendered = render_export_check_markdown(exp, vis)
        self.assertEqual(rendered, render_export_check_markdown(exp, vis))
        self.assertIn("# Scope Export Visibility Check", rendered)
        self.assertIn("- `status`: `PASS`", rendered)
        self.assertIn("- `checked_field_count`: `1`", rendered)
        self.assertIn("- `title`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)

    def test_rejects_hidden_field_and_scope_mismatch(self) -> None:
        vis = _visibility()
        with self.assertRaisesRegex(ValueError, "SCOPE-VISIBILITY-001"):
            render_export_check_markdown(_export({"internal": "secret"}), vis)
        with self.assertRaisesRegex(ValueError, "SCOPE-VISIBILITY-001"):
            render_export_check_markdown(_export({"budget": 100}, audience="client"), vis)
        with self.assertRaises(ValueError):
            render_export_check_markdown(_export({"title": "x"}, scope="scope://github.com/org/other"), vis)

    def test_rejects_hygiene_violations(self) -> None:
        vis = _visibility()
        for unsafe, code in (
            ("/h" + "ome/alice/private", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, code):
                render_export_check_markdown(_export({"title": unsafe}), vis)


if __name__ == "__main__":
    unittest.main()
