# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone standard/source_diff_markdown.py."""

from __future__ import annotations

import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from source_diff import SOURCE_DIFF_SCHEMA, build_source_diff
from source_diff_markdown import render_source_diff_markdown

SCOPE = "scope://github.com/demo/project"
NOW = datetime(2026, 12, 29, 9, 0, tzinfo=UTC)
VISIBILITY = {
    "schema": "wellmanifest.scope/visibility/v1",
    "scope": SCOPE,
    "fields": {
        "revision": ["client", "contractor", "owner"],
        "status": ["client", "contractor", "owner"],
        "complete": ["client", "contractor", "owner"],
    },
}


def _luhn_pan(prefix: str) -> str:
    digits = [int(ch) for ch in prefix]
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        value = digit * 2 if idx % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    return prefix + str((10 - (total % 10)) % 10)


class SourceDiffMarkdownTests(unittest.TestCase):
    def _sample_diff(self) -> dict:
        return build_source_diff(
            {
                "base": {"revision": 1, "status": "OPEN", "complete": True},
                "local": {"revision": 2, "status": "OPEN", "complete": True},
                "incoming": {"revision": 2, "status": "DONE", "complete": True},
            },
            scope=SCOPE,
            audience="owner",
            visibility=VISIBILITY,
            grant={
                "grant_id": "grant-diff-001",
                "scope": SCOPE,
                "audience": "owner",
                "operation": "export",
                "expires_at": "2026-12-29T10:00:00Z",
            },
            now=NOW,
        )

    def test_live_build_source_diff_renders_deterministically(self) -> None:
        doc = self._sample_diff()
        self.assertEqual(doc["schema"], SOURCE_DIFF_SCHEMA)
        rendered = render_source_diff_markdown(doc)
        self.assertEqual(rendered, render_source_diff_markdown(doc))
        self.assertIn("# Scope 3-Version Source Diff", rendered)
        self.assertIn(f"`scope`: `{SCOPE}` | `audience`: `owner`", rendered)
        self.assertIn("`base_to_local`", rendered)
        self.assertIn("`base_to_incoming`", rendered)
        self.assertIn("`local_to_incoming`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertTrue(rendered.endswith("\n"))

    def test_escaping_and_fail_closed_guards(self) -> None:
        doc = self._sample_diff()
        escaped = render_source_diff_markdown({**doc, "scope": "scope://a|b\nc"})
        self.assertIn(r"`scope`: `scope://a\|b c`", escaped)

        for bad, pattern in (
            ({"schema": "wrong/v1"}, "invalid_source_diff_schema"),
            ({**doc, "production_gate": "GO"}, "hold_invariants_violated"),
            ({**doc, "acceptance_granted": True}, "hold_invariants_violated"),
            ({**doc, "audience": "public"}, "invalid_source_diff_audience"),
            ({**doc, "status": "READY"}, "invalid_source_diff_status"),
            ({**doc, "changed": "yes"}, "invalid_source_diff_changed"),
            ({**doc, "provenance": {**doc["provenance"], "source_sha256": "bad"}}, "invalid_source_diff_digest"),
            ({**doc, "scope": "/h" + "ome/alice/scope"}, "host_path_leak"),
            ({**doc, "scope": "s" + "k-" + ("A" * 24)}, "secret_pattern_detected"),
            ({**doc, "scope": _luhn_pan("411111111111111")}, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, pattern):
                render_source_diff_markdown(bad)


if __name__ == "__main__":
    unittest.main()
