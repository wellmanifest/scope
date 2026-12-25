from __future__ import annotations

import hashlib
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "dsl-manifest.json"
VERSION = ROOT / "VERSION"
EXPECTED_SCHEMA_REF = (
    "https://raw.githubusercontent.com/wellmanifest/dsl/"
    "c9b44856168e80a0738342d0551c0f2ff64012c2/schemas/dsl-manifest.schema.json"
)


class DslManifestTest(unittest.TestCase):
    def test_manifest_uses_pinned_dsl_v1_schema_and_current_version(self) -> None:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(data["$schema"], EXPECTED_SCHEMA_REF)
        self.assertEqual(data["schema"], "wellmanifest.dsl/manifest/v1")
        self.assertEqual(data["version"], VERSION.read_text(encoding="utf-8").strip())
        self.assertNotIn("wellmanifest.dev", MANIFEST.read_text(encoding="utf-8"))

    def test_manifest_artifact_digests_match_disk(self) -> None:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertGreater(len(data["artifacts"]), 0)
        for artifact in data["artifacts"]:
            path = ROOT / artifact["path"]
            self.assertTrue(path.is_file(), f"missing artifact {artifact['path']}")
            actual = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(artifact["digest"], actual, artifact["path"])


if __name__ == "__main__":
    unittest.main()
