# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.export_markdown.render_scope_export_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from export_markdown import render_scope_export_markdown  # noqa: E402


def _sample_export() -> dict[str, object]:
    return {
        "schema": "wellmanifest.scope/export/v1",
        "scope": "scope://github.com/org/demo",
        "audience": "client",
        "grant_id": "grant-export-001",
        "data": {
            "title": "Demo",
            "count": 3,
            "ratio": 0.5,
            "active": True,
            "note": None,
            "tags": ["a"],
            "meta": {"k": "v"},
        },
    }


class ExportMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_sorted_export_markdown(self) -> None:
        doc = _sample_export()
        rendered = render_scope_export_markdown(doc)
        self.assertEqual(rendered, render_scope_export_markdown(doc))
        self.assertIn("# Scope Export Envelope", rendered)
        self.assertIn("- `scope`: `scope://github.com/org/demo`", rendered)
        self.assertIn("- `audience`: `client`", rendered)
        self.assertIn("- `grant_id`: `grant-export-001`", rendered)
        self.assertIn("- `field_count`: `7`", rendered)
        self.assertIn("| `active` | `boolean` |", rendered)
        self.assertIn("| `count` | `integer` |", rendered)
        self.assertIn("| `meta` | `object` |", rendered)
        self.assertIn("| `note` | `null` |", rendered)
        self.assertIn("| `ratio` | `number` |", rendered)
        self.assertIn("| `tags` | `array` |", rendered)
        self.assertIn("| `title` | `string` |", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)

    def test_empty_data_renders_none(self) -> None:
        doc = _sample_export()
        doc["data"] = {}
        rendered = render_scope_export_markdown(doc)
        self.assertIn("- `field_count`: `0`", rendered)
        self.assertIn("_none_", rendered)

    def test_rejects_invalid_exports(self) -> None:
        missing_grant = _sample_export()
        del missing_grant["grant_id"]
        bad_aud = {**_sample_export(), "audience": "public"}
        for bad in ({"schema": "wrong"}, missing_grant, bad_aud):
            with self.assertRaises(ValueError):
                render_scope_export_markdown(bad)

    def test_rejects_hygiene_violations(self) -> None:
        cases = (
            ("/h" + "ome/alice/private", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        )
        for bad_val, expected_code in cases:
            doc = _sample_export()
            doc["data"] = {"note": bad_val}
            with self.assertRaisesRegex(ValueError, expected_code):
                render_scope_export_markdown(doc)


if __name__ == "__main__":
    unittest.main()
