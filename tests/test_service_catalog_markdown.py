# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.service_catalog_markdown.render_service_catalog_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from service_catalog_markdown import render_service_catalog_markdown  # noqa: E402


def _sample_catalog() -> dict[str, object]:
    return {
        "schema": "wellmanifest.scope/service-catalog/v1",
        "services": [
            {"reference": "service://github.com/org/demo/zeta"},
            {"reference": "service://github.com/org/demo/alpha"},
        ],
    }


class ServiceCatalogMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_sorted_catalog_markdown(self) -> None:
        cat = _sample_catalog()
        rendered = render_service_catalog_markdown(cat)
        self.assertEqual(rendered, render_service_catalog_markdown(cat))
        self.assertIn("# Scope Service Catalog", rendered)
        self.assertIn("- `service_count`: `2`", rendered)
        self.assertIn("| `service://github.com/org/demo/alpha` |", rendered)
        self.assertIn("| `service://github.com/org/demo/zeta` |", rendered)
        self.assertLess(
            rendered.index("demo/alpha"),
            rendered.index("demo/zeta"),
        )
        self.assertIn("`production_gate`: `HOLD`", rendered)

    def test_empty_catalog_and_invalid_cases(self) -> None:
        empty = {
            "schema": "wellmanifest.scope/service-catalog/v1",
            "services": [],
        }
        rendered = render_service_catalog_markdown(empty)
        self.assertIn("- `service_count`: `0`", rendered)
        self.assertIn("_none_", rendered)

        dup = {
            "schema": "wellmanifest.scope/service-catalog/v1",
            "services": [
                {"reference": "service://github.com/org/demo/api"},
                {"reference": "service://github.com/org/demo/api"},
            ],
        }
        for bad in ({"schema": "wrong"}, dup):
            with self.assertRaises(ValueError):
                render_service_catalog_markdown(bad)

    def test_rejects_hygiene_violations(self) -> None:
        for unsafe, code in (
            ("/h" + "ome/alice/private", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            bad = {
                "schema": "wellmanifest.scope/service-catalog/v1",
                "services": [{"reference": unsafe}],
            }
            with self.assertRaisesRegex(ValueError, code):
                render_service_catalog_markdown(bad)


if __name__ == "__main__":
    unittest.main()
