# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone standard/package_documents_markdown.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from package_documents import REQUIRED_DOCUMENTS, check_package_documents
from package_documents_markdown import render_package_documents_report_markdown


def _valid_report() -> dict[str, object]:
    return {
        "projects": 1,
        "files": 8,
        "excluded_files": 0,
        "relative_links": 2,
        "external_links_not_checked": 1,
        "missing_documents": [],
        "empty_documents": [],
        "repeated_content": [],
        "broken_links": [],
        "ok": True,
    }


def _luhn_pan(prefix: str) -> str:
    digits = [int(ch) for ch in prefix]
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        value = digit * 2 if idx % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    check = (10 - (total % 10)) % 10
    return prefix + str(check)


PROJECT = "github.com/studio/offer"


def _tree_doc() -> dict[str, object]:
    return {
        "schema": "wellmanifest.scope/project-tree/v1",
        "domains": [
            {
                "domain": "github.com",
                "orgs": [
                    {
                        "org": "studio",
                        "projects": [
                            {
                                "domain": "github.com",
                                "org": "studio",
                                "project": "offer",
                                "path": PROJECT,
                                "scope": f"scope://{PROJECT}",
                            }
                        ],
                    }
                ],
            }
        ],
    }


class PackageDocumentsMarkdownTests(unittest.TestCase):
    def test_live_clean_package_renders_pass_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / PROJECT
            pkg.mkdir(parents=True)
            sentence = (
                "This package document contains clear original project guidance "
                "describing scope, ownership, verification steps, and boundaries."
            )
            for name in REQUIRED_DOCUMENTS:
                (pkg / name).write_text(f"# {name}\n\n{name}: {sentence}\n", encoding="utf-8")
            (pkg / "README.md").write_text(
                f"# README\n\n{sentence} See [todo](todo.md).\n", encoding="utf-8"
            )
            report = check_package_documents(_tree_doc(), Path(tmp))
            self.assertTrue(report["ok"])
            rendered = render_package_documents_report_markdown(report)
            self.assertEqual(rendered, render_package_documents_report_markdown(report))
            self.assertIn("# Scope Package Documents Check", rendered)
            self.assertIn("- `status`: `PASS` | `ok`: `true`", rendered)
            self.assertIn("| `projects` | 1 |", rendered)
            self.assertIn("## Authority Boundaries", rendered)
            self.assertIn("- `production_gate`: `HOLD`", rendered)
            self.assertTrue(rendered.endswith("\n"))

    def test_live_failing_package_renders_all_finding_sections(self) -> None:
        repeated = (
            "Repeated canonical paragraph with well over one hundred and twenty "
            "characters of deterministic descriptive text used strictly for unit test verification."
        )
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / PROJECT
            docs = pkg / "docs"
            docs.mkdir(parents=True)
            (docs / "canonical.md").write_text(f"# Canonical\n\n{repeated}\n", encoding="utf-8")
            for name in REQUIRED_DOCUMENTS:
                if name == "evidence.md":
                    continue
                if name == "bench.md":
                    (pkg / name).write_text("# Bench\n", encoding="utf-8")
                elif name == "research.md":
                    (pkg / name).write_text(f"# Research\n\n{repeated}\n", encoding="utf-8")
                elif name == "README.md":
                    (pkg / name).write_text(
                        "# README\n\nPrimary map linking to [missing](missing.md) and enough own words to stay valid here.\n",
                        encoding="utf-8",
                    )
                else:
                    (pkg / name).write_text(
                        f"# {name}\n\nSufficient unique project text describing concrete obligations for {name} checks today.\n",
                        encoding="utf-8",
                    )
            report = check_package_documents(_tree_doc(), Path(tmp))
            self.assertFalse(report["ok"])
            rendered = render_package_documents_report_markdown(report)
            self.assertIn("- `status`: `FAIL` | `ok`: `false`", rendered)
            self.assertIn(f"`{PROJECT}/evidence.md`", rendered)
            self.assertIn(f"`{PROJECT}/bench.md`", rendered)
            self.assertIn(f"`{PROJECT}/research.md`", rendered)
            self.assertIn(f"`{PROJECT}/docs/canonical.md`", rendered)
            self.assertIn("`missing.md`", rendered)
            self.assertIn("`missing file`", rendered)

    def test_escapes_markdown_pipes_and_newlines(self) -> None:
        report = _valid_report()
        report["ok"] = False
        report["broken_links"] = [
            {"file": "pkg/a|b.md", "target": "c\nd.md", "problem": "missing|file"}
        ]
        rendered = render_package_documents_report_markdown(report)
        self.assertIn(r"`pkg/a\|b.md`", rendered)
        self.assertIn("`c d.md`", rendered)
        self.assertIn(r"`missing\|file`", rendered)

    def test_rejects_ok_mismatch_invalid_counts_and_authority_escalation(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_package_documents_report"):
            render_package_documents_report_markdown(["not-a-mapping"])  # type: ignore[arg-type]

        bad_ok = _valid_report()
        bad_ok["missing_documents"] = ["pkg/README.md"]
        with self.assertRaisesRegex(ValueError, "package_documents_ok_mismatch"):
            render_package_documents_report_markdown(bad_ok)

        bad_count = _valid_report()
        bad_count["files"] = True
        with self.assertRaisesRegex(ValueError, "invalid_count_files"):
            render_package_documents_report_markdown(bad_count)

        neg_count = _valid_report()
        neg_count["projects"] = -1
        with self.assertRaisesRegex(ValueError, "invalid_count_projects"):
            render_package_documents_report_markdown(neg_count)

        bad_auth = _valid_report()
        bad_auth["authority"] = True
        with self.assertRaisesRegex(ValueError, "hold_invariants_violated"):
            render_package_documents_report_markdown(bad_auth)

        bad_gate = _valid_report()
        bad_gate["production_gate"] = "GO"
        with self.assertRaisesRegex(ValueError, "hold_invariants_violated"):
            render_package_documents_report_markdown(bad_gate)

    def test_rejects_host_paths_secrets_and_luhn_pans(self) -> None:
        host_report = _valid_report()
        host_report["ok"] = False
        host_report["missing_documents"] = ["/h" + "ome/alice/pkg/README.md"]
        with self.assertRaisesRegex(ValueError, "host_path_leak"):
            render_package_documents_report_markdown(host_report)

        secret_report = _valid_report()
        secret_report["ok"] = False
        secret_report["empty_documents"] = ["gh" + "p_" + "A" * 24]
        with self.assertRaisesRegex(ValueError, "secret_pattern_detected"):
            render_package_documents_report_markdown(secret_report)

        pan_report = _valid_report()
        pan_report["ok"] = False
        pan_report["missing_documents"] = [_luhn_pan("411111111111111")]
        with self.assertRaisesRegex(ValueError, "payment_card_pan_forbidden"):
            render_package_documents_report_markdown(pan_report)


if __name__ == "__main__":
    unittest.main()
