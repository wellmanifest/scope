"""Required documents and relative links of a project package (PE-01)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))

import conformance  # noqa: E402
from package_documents import REQUIRED_DOCUMENTS, check_package_documents  # noqa: E402

PROJECT = "github.com/studio/offer"
TREE = {
    "schema": "wellmanifest.scope/project-tree/v1",
    "domains": [{"domain": "github.com", "orgs": [{"org": "studio", "projects": [{
        "domain": "github.com", "org": "studio", "project": "offer",
        "path": PROJECT, "scope": f"scope://{PROJECT}",
    }]}]}],
}


class PackageDocumentsTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / "package"
        for name in REQUIRED_DOCUMENTS:
            self.write(name, f"# {name}\n")

    def write(self, name: str, text: str) -> None:
        path = self.root / PROJECT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def problems(self, text: str, **options: object) -> list[tuple[str, str]]:
        self.write("README.md", text)
        report = check_package_documents(TREE, self.root, **options)
        self.assertEqual(report["ok"], not report["broken_links"])
        return [(item["target"], item["problem"]) for item in report["broken_links"]]

    def test_complete_package_passes(self) -> None:
        report = check_package_documents(TREE, self.root)
        self.assertTrue(report["ok"])
        self.assertEqual((1, 8), (report["projects"], report["files"]))

    def test_each_required_document_is_needed(self) -> None:
        for name in REQUIRED_DOCUMENTS:
            with self.subTest(name):
                path = self.root / PROJECT / name
                path.rename(path.with_suffix(".old"))
                report = check_package_documents(TREE, self.root)
                self.assertFalse(report["ok"])
                self.assertEqual([f"{PROJECT}/{name}"], report["missing_documents"])
                path.with_suffix(".old").rename(path)

    def test_valid_links(self) -> None:
        self.write("todo.md", (
            '<a id="pe-01"></a>\n# Zażółć `kod` – (część) 1\n## Plan\n## Plan\n'
            "## [Link](#plan) end ##\n"
        ))
        self.write("a file (1).md", "x\n")
        for text in (
            "[a](todo.md#pe-01) [b](todo.md#zażółć-kod--część-1) [c](todo.md#plan-1)",
            "[d](todo.md#link-end) [e](../offer/oss.md) [f](.) ![g](<a file (1).md>)",
            '[h](a%20file%20(1).md) [i](todo.md "Title") [j](todo.md?plain=1)',
            "# Here\n[k](#here)\n\n[ref]: todo.md#plan",
            "`[code](none.md)` ``[more](`none.md)``",
            "```md\n[fence](none.md)\n```\n~~~\n```\n[tilde](none.md)\n~~~",
        ):
            with self.subTest(text=text):
                self.assertEqual([], self.problems(text))

    def test_broken_links(self) -> None:
        cases = {
            "[a](none.md)": ("none.md", "missing file"),
            "[ref]: none.md": ("none.md", "missing file"),
            "[a](todo.md#none)": ("todo.md#none", "missing anchor"),
            "[a](#none)": ("#none", "missing anchor"),
            "[a](/etc/hosts)": ("/etc/hosts", "leaves the package"),
            "[a](../../../../x.md)": ("../../../../x.md", "leaves the package"),
            "```\ncode\n```\n[a](none.md)": ("none.md", "missing file"),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual([expected], self.problems(text))

    def test_link_through_a_symlink_leaves_the_package(self) -> None:
        outside = self.root.parent / "outside.md"
        outside.write_text("x\n", encoding="utf-8")
        (self.root / PROJECT / "linked.md").symlink_to(outside)
        self.assertEqual([("linked.md", "leaves the package")], self.problems("[a](linked.md)"))

    def test_external_links_are_counted_and_not_opened(self) -> None:
        self.write("README.md", "[a](https://example.invalid/x) [b](mailto:a@example.invalid)")
        report = check_package_documents(TREE, self.root)
        self.assertEqual((True, 2), (report["ok"], report["external_links_not_checked"]))

    def test_excluded_source_is_counted(self) -> None:
        self.write("research/import/old.md", "[a](none.md)")
        self.assertFalse(check_package_documents(TREE, self.root)["ok"])
        report = check_package_documents(TREE, self.root, exclude=["*/research/import/*"])
        self.assertEqual((True, 1), (report["ok"], report["excluded_files"]))

    def test_command_reports_every_problem(self) -> None:
        tree = self.root / "project-tree.json"
        tree.write_text(json.dumps(TREE), encoding="utf-8")
        command = ["--file", str(tree), "--documents", str(self.root)]
        for text, code in (("fine", 0), ("[a](none.md) [b](#none)", 1)):
            self.write("README.md", text)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(code, conformance.main(command))
        for expected in ("SCOPE-DOC-001", "none.md: missing file", "#none: missing anchor"):
            self.assertIn(expected, output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(1, conformance.main([*command, "--json"]))
        self.assertEqual(2, len(json.loads(output.getvalue())["documents"]["broken_links"]))


if __name__ == "__main__":
    unittest.main()
