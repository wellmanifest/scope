# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone standard/return_receipt_markdown.py."""

from __future__ import annotations

import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from return_receipt import RETURN_RECEIPT_SCHEMA, export_return_receipt
from return_receipt_markdown import render_return_receipt_markdown

SCOPE = "scope://github.com/demo/project"
NOW = datetime(2026, 12, 29, 9, 0, tzinfo=UTC)
VISIBILITY = {
    "schema": "wellmanifest.scope/visibility/v1",
    "scope": SCOPE,
    "fields": {
        "snapshots": ["client", "contractor"],
        "base": ["client", "contractor"],
        "local": ["client", "contractor"],
        "incoming": ["client", "contractor"],
        "revision": ["client", "contractor"],
        "complete": ["client", "contractor"],
        "decisions": ["client", "contractor"],
        "dedupe_key": ["client", "contractor"],
        "outcome": ["client", "contractor"],
        "evidence_hashes": ["client", "contractor"],
        "gap_codes": ["client", "contractor"],
    },
}


def _luhn_pan(prefix: str) -> str:
    digits = [int(ch) for ch in prefix]
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        value = digit * 2 if idx % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    return prefix + str((10 - (total % 10)) % 10)


class ReturnReceiptMarkdownTests(unittest.TestCase):
    def _sample_receipt(self) -> dict:
        return export_return_receipt(
            {"complete": True, "outcome": "PASS", "decisions": [], "gap_codes": []},
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant={
                "grant_id": "grant-return-001",
                "scope": SCOPE,
                "audience": "client",
                "operation": "export",
                "expires_at": "2026-12-29T10:00:00Z",
            },
            now=NOW,
            source_sha256=None,
            redaction_applied=False,
        )

    def test_live_export_return_receipt_renders_deterministically(self) -> None:
        receipt = self._sample_receipt()
        self.assertEqual(receipt["schema"], RETURN_RECEIPT_SCHEMA)
        rendered = render_return_receipt_markdown(receipt)
        self.assertEqual(rendered, render_return_receipt_markdown(receipt))
        self.assertIn("# Scope Return Receipt", rendered)
        self.assertIn(f"- `scope`: `{SCOPE}`", rendered)
        self.assertIn("- `audience`: `client`", rendered)
        self.assertIn("`source_sha256`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertTrue(rendered.endswith("\n"))

    def test_escaping_and_fail_closed_guards(self) -> None:
        receipt = self._sample_receipt()
        escaped = render_return_receipt_markdown(
            {**receipt, "export": {**receipt["export"], "scope": "scope://a|b\nc"}}
        )
        self.assertIn(r"- `scope`: `scope://a\|b c`", escaped)

        for bad, pattern in (
            ({"schema": "wrong/v1"}, "invalid_return_receipt_schema"),
            ({**receipt, "production_gate": "GO"}, "hold_invariants_violated"),
            ({**receipt, "acceptance_granted": True}, "hold_invariants_violated"),
            ({**receipt, "export": {**receipt["export"], "audience": "public"}}, "invalid_return_receipt_audience"),
            ({**receipt, "provenance": {**receipt["provenance"], "source_sha256": "bad"}}, "invalid_return_receipt_digest"),
            ({**receipt, "provenance": {**receipt["provenance"], "redaction_applied": "no"}}, "invalid_return_receipt_redaction"),
            ({**receipt, "export": {**receipt["export"], "scope": "/h" + "ome/alice/scope"}}, "host_path_leak"),
            ({**receipt, "export": {**receipt["export"], "scope": "s" + "k-" + ("A" * 24)}}, "secret_pattern_detected"),
            ({**receipt, "export": {**receipt["export"], "scope": _luhn_pan("411111111111111")}}, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, pattern):
                render_return_receipt_markdown(bad)


if __name__ == "__main__":
    unittest.main()
