"""Python and ESM give the same explicit result for the shared vectors (SC-03)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))

import conformance  # noqa: E402
from reference import ScopeError  # noqa: E402


class ParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vectors = json.loads(conformance.PARITY_VECTORS.read_text(encoding="utf-8"))

    def run_changed(self) -> dict:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vectors.json"
            path.write_text(json.dumps(self.vectors), encoding="utf-8")
            return conformance.run_parity(path)

    def test_both_runtimes_match_the_vectors(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("node not installed")
        report = conformance.run_parity()
        self.assertEqual(("PASS", "PASS"), (report["python"], report["esm"]))

    def test_vectors_cover_every_tier_and_wrong_parents(self) -> None:
        cases = {case["id"]: case["expect"] for case in self.vectors["cases"]}
        for tier in ("project", "workspace", "user"):
            self.assertEqual(tier, cases[f"scope-{tier}"]["tier"])
        for wrong in ("workspace-of-another-project", "user-of-another-workspace", "user-skips-workspace"):
            self.assertEqual({"code": "SCOPE-PATH-001"}, cases[f"tree-{wrong}"])

    def test_wrong_expectation_and_duplicate_id_fail(self) -> None:
        self.vectors["cases"][0]["expect"]["tier"] = "user"
        with self.assertRaisesRegex(ScopeError, "python differs.*scope-project"):
            self.run_changed()
        self.setUp()
        self.vectors["cases"].append(self.vectors["cases"][0])
        with self.assertRaisesRegex(ScopeError, "Duplicate case id"):
            self.run_changed()

    def test_esm_difference_fails(self) -> None:
        results = {case["id"]: case["expect"] for case in self.vectors["cases"]}
        results["scope-user"] = {"code": "SCOPE-URI-001"}
        process = mock.Mock(returncode=0, stdout=json.dumps(results))
        with mock.patch.object(conformance.shutil, "which", return_value="node"), \
                mock.patch.object(conformance.subprocess, "run", return_value=process), \
                self.assertRaisesRegex(ScopeError, "esm differs.*scope-user"):
            conformance.run_parity()

    def test_missing_node_is_not_a_pass(self) -> None:
        with mock.patch.object(conformance.shutil, "which", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(1, conformance.main(["--parity"]))
        self.assertIn("NOT_RUN", output.getvalue())


if __name__ == "__main__":
    unittest.main()
