# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone standard/criterion_readback_markdown.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from criterion_readback import readback_envelope
from criterion_readback_markdown import render_criterion_readback_envelope_markdown


def _luhn_pan(prefix: str) -> str:
    digits = [int(ch) for ch in prefix]
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        value = digit * 2 if idx % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    return prefix + str((10 - (total % 10)) % 10)


class CriterionReadbackMarkdownTests(unittest.TestCase):
    def test_live_readback_envelope_renders_unknown_deterministically(self) -> None:
        env = readback_envelope({"scope": "invalid"}, "2026-12-29T18:30:00Z")
        self.assertEqual(env["state"], "UNKNOWN")
        rendered = render_criterion_readback_envelope_markdown(env)
        self.assertEqual(rendered, render_criterion_readback_envelope_markdown(env))
        self.assertIn("# Scope Criterion Readback", rendered)
        self.assertIn("- `state`: `UNKNOWN` | `reason`: `INVALID_INPUT`", rendered)
        self.assertIn("## Items", rendered)
        self.assertIn("_none_", rendered)
        self.assertIn("- `production_gate`: `HOLD`", rendered)
        self.assertTrue(rendered.endswith("\n"))

    def test_verified_failed_items_and_markdown_escaping(self) -> None:
        rendered = render_criterion_readback_envelope_markdown(
            {
                "state": "VERIFIED",
                "reason": "PUB|LINE\nOK",
                "expires_at": "2026-12-30T00:00:00Z",
                "items": ["item|1", "item\n2"],
            }
        )
        self.assertIn(r"- `state`: `VERIFIED` | `reason`: `PUB\|LINE OK`", rendered)
        self.assertIn("- `expires_at`: `2026-12-30T00:00:00Z`", rendered)
        self.assertIn(r"- `item\|1`", rendered)
        self.assertIn("- `item 2`", rendered)

        failed = render_criterion_readback_envelope_markdown(
            {"state": "FAILED", "reason": "RUNTIME", "items": []}
        )
        self.assertIn("- `state`: `FAILED` | `reason`: `RUNTIME`", failed)

    def test_rejects_invalid_shape_authority_escalation_and_hygiene(self) -> None:
        for bad, pattern in (
            (["not-mapping"], "invalid_criterion_readback_envelope"),
            ({"state": "OPEN", "reason": "X", "items": []}, "invalid_criterion_readback_state"),
            ({"state": "UNKNOWN", "reason": "   ", "items": []}, "invalid_criterion_readback_reason"),
            ({"state": "UNKNOWN", "reason": "X", "items": "abc"}, "invalid_criterion_readback_items"),
            ({"state": "UNKNOWN", "reason": "X", "items": [], "expires_at": ""}, "invalid_criterion_readback_expires_at"),
            ({"state": "VERIFIED", "reason": "X", "items": [], "authority": True}, "hold_invariants_violated"),
            ({"state": "VERIFIED", "reason": "X", "items": [], "production_gate": "GO"}, "hold_invariants_violated"),
            ({"state": "UNKNOWN", "reason": "X", "items": ["/h" + "ome/alice/scope"]}, "host_path_leak"),
            ({"state": "UNKNOWN", "reason": "X", "items": ["gh" + "p_" + ("A" * 24)]}, "secret_pattern_detected"),
            ({"state": "UNKNOWN", "reason": "X", "items": [_luhn_pan("411111111111111")]}, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, pattern):
                render_criterion_readback_envelope_markdown(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
