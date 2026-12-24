"""Availability of project nodes and the mapping of a package directory (SC-01)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from conformance import check_tree_package  # noqa: E402
from reference import ScopeError, validate_project_tree  # noqa: E402

REVISION = "0063e7777b034c26b36a26196f4d68d2739e3756"


def node(org: str, project: str, **extra: object) -> dict:
    path = f"github.com/{org}/{project}"
    return {
        "domain": "github.com",
        "org": org,
        "project": project,
        "path": path,
        "scope": f"scope://{path}",
        **extra,
    }


def tree(*nodes: dict) -> dict:
    orgs: dict[str, list] = {}
    for item in nodes:
        orgs.setdefault(item["org"], []).append(item)
    return {
        "schema": "wellmanifest.scope/project-tree/v1",
        "domains": [
            {
                "domain": "github.com",
                "orgs": [{"org": org, "projects": items} for org, items in orgs.items()],
            }
        ],
    }


KNOWN = node("wellmanifest", "scope", availability="available", revision=REVISION)
UNKNOWN = node("moditok", "moditok", availability="reference")


class AvailabilityTests(unittest.TestCase):
    def assertCode(self, code: str, doc: dict) -> None:
        with self.assertRaises(ScopeError) as ctx:
            validate_project_tree(doc)
        self.assertEqual(ctx.exception.code, code)

    def test_status_is_optional_in_a_plain_tree(self) -> None:
        validate_project_tree(tree(node("wellmanifest", "scope")))
        validate_project_tree(tree(KNOWN, UNKNOWN))

    def test_available_needs_an_exact_revision(self) -> None:
        for revision in (None, "main", REVISION[:12], REVISION.upper(), REVISION + "\n"):
            broken = copy.deepcopy(KNOWN)
            broken.pop("revision")
            if revision is not None:
                broken["revision"] = revision
            self.assertCode("SCOPE-AVAIL-001", tree(broken))

    def test_reference_cannot_claim_a_revision(self) -> None:
        self.assertCode("SCOPE-AVAIL-001", tree({**UNKNOWN, "revision": REVISION}))
        self.assertCode(
            "SCOPE-AVAIL-001", tree(node("moditok", "moditok", revision=REVISION))
        )

    def test_unknown_status_is_rejected(self) -> None:
        for status in ("missing", "", None, True, ["available"]):
            self.assertCode("SCOPE-AVAIL-001", tree({**UNKNOWN, "availability": status}))


class TreePackageTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "package"
        for item in (KNOWN, UNKNOWN):
            self.add(item)

    def add(self, item: dict, **changes: object) -> Path:
        directory = self.root / item["path"]
        directory.mkdir(parents=True, exist_ok=True)
        identity = {key: item[key] for key in ("domain", "org", "project", "path", "scope")}
        (directory / "scope.json").write_text(json.dumps({**identity, **changes}))
        return directory

    def assertCode(self, code: str, doc: dict) -> None:
        with self.assertRaises(ScopeError) as ctx:
            check_tree_package(doc, self.root)
        self.assertEqual(ctx.exception.code, code)

    def test_matching_package_reports_each_status(self) -> None:
        self.assertEqual(
            check_tree_package(tree(KNOWN, UNKNOWN), self.root),
            {"projects": 2, "available": 1, "reference": 1},
        )

    def test_entry_without_directory(self) -> None:
        ghost = node("wellmanifest", "ghost", availability="reference")
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN, ghost))

    def test_directory_without_entry(self) -> None:
        self.assertCode("SCOPE-PATH-001", tree(KNOWN))
        (self.root / "github.com/moditok/Extra").mkdir()
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN))

    def test_domain_directory_without_entry(self) -> None:
        (self.root / "gitlab.com/a/b").mkdir(parents=True)
        (self.root / "gitlab.com/a/b/scope.json").write_text("{}")
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN))

    def test_duplicate_entry(self) -> None:
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN, UNKNOWN))

    def test_descriptor_names_another_scope(self) -> None:
        self.add(UNKNOWN, scope=KNOWN["scope"])
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN))

    def test_descriptor_is_required_and_readable(self) -> None:
        descriptor = self.root / UNKNOWN["path"] / "scope.json"
        descriptor.write_text("[]")
        self.assertCode("SCOPE-SCHEMA-001", tree(KNOWN, UNKNOWN))
        descriptor.unlink()
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN))

    def test_symlink_is_not_a_project_directory(self) -> None:
        directory = self.root / UNKNOWN["path"]
        outside = self.root.parent / "outside"
        directory.rename(outside)
        directory.symlink_to(outside, target_is_directory=True)
        self.assertCode("SCOPE-PATH-001", tree(KNOWN, UNKNOWN))

    def test_package_needs_an_explicit_status(self) -> None:
        self.assertCode("SCOPE-AVAIL-001", tree(KNOWN, node("moditok", "moditok")))

    def test_command_line(self) -> None:
        manifest = self.root / "project-tree.json"
        command = [
            sys.executable,
            str(STANDARD_DIR / "conformance.py"),
            "--file",
            str(manifest),
            "--root",
            str(self.root),
            "--json",
        ]
        manifest.write_text(json.dumps(tree(KNOWN, UNKNOWN)))
        passed = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertEqual(json.loads(passed.stdout)["package"]["reference"], 1)
        manifest.write_text(json.dumps(tree(KNOWN)))
        failed = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(json.loads(failed.stdout)["code"], "SCOPE-PATH-001")


if __name__ == "__main__":
    unittest.main()
