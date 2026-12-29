# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.scope_binding_markdown.render_scope_binding_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from scope_binding_markdown import render_scope_binding_markdown  # noqa: E402


def _sample_binding() -> dict[str, object]:
    scope = "scope://github.com/org/demo"
    return {
        "schema": "wellmanifest.scope/binding/v1",
        "scope": scope,
        "custody": {"scope": scope},
        "runtime": {"scope": scope, "vm_id": "vm-demo-01"},
        "delivery": {"scope": scope, "service_ref": "service://github.com/org/demo/api"},
        "consumer": {"scope": scope},
        "identity": {"sub": "user-1"},
    }


class ScopeBindingMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_binding_markdown(self) -> None:
        binding = _sample_binding()
        rendered = render_scope_binding_markdown(binding)
        self.assertEqual(rendered, render_scope_binding_markdown(binding))
        self.assertIn("# Scope Binding Record", rendered)
        self.assertIn("- `scope`: `scope://github.com/org/demo`", rendered)
        self.assertIn("| `runtime` | `scope://github.com/org/demo` | `vm-demo-01` |", rendered)
        self.assertIn("| `delivery` | `scope://github.com/org/demo` | `service://github.com/org/demo/api` |", rendered)
        self.assertIn("| `consumer` | `scope://github.com/org/demo` | `-` |", rendered)
        self.assertIn("| `identity` | `-` | `user-1` |", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)

    def test_rejects_invalid_and_mismatched_bindings(self) -> None:
        with self.assertRaises(ValueError):
            render_scope_binding_markdown({"schema": "wrong"})
        bad_runtime = _sample_binding()
        bad_runtime["runtime"] = {"scope": "scope://github.com/org/other", "vm_id": "vm-1"}
        with self.assertRaisesRegex(ValueError, "SCOPE-BIND-001"):
            render_scope_binding_markdown(bad_runtime)

    def test_rejects_hygiene_violations(self) -> None:
        for unsafe, code in (
            ("/h" + "ome/alice/private", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            bad = _sample_binding()
            bad["identity"] = {"sub": unsafe}
            with self.assertRaisesRegex(ValueError, code):
                render_scope_binding_markdown(bad)


if __name__ == "__main__":
    unittest.main()
