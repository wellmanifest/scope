"""Cross-runtime conformance tests for wellmanifest/scope."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from conformance import run_all  # noqa: E402
from reference import (  # noqa: E402
    ScopeError,
    assert_secret_free,
    parse_device_ref,
    parse_project_path,
    parse_scope,
    parse_service_ref,
)


class ScopeStandardTests(unittest.TestCase):
    def test_conformance_suite_passes(self) -> None:
        report = run_all()
        self.assertTrue(report["ok"])
        self.assertEqual(len(report["valid_fixtures"]), 11)
        self.assertEqual(len(report["invalid_fixtures_rejected"]), 17)

    def test_project_path_and_scope_bijection(self) -> None:
        scope = parse_scope("scope://twinerd.com/heyasa/llm-pool")
        path_scope = parse_project_path("twinerd.com/heyasa/llm-pool")
        self.assertEqual(scope, path_scope)
        self.assertEqual(scope.tier, "project")
        self.assertEqual(scope.path, "twinerd.com/heyasa/llm-pool")
        self.assertEqual(scope.project_path, "twinerd.com/heyasa/llm-pool")
        self.assertEqual(scope.org, "heyasa")
        self.assertEqual(scope.organization, "heyasa")
        svc = parse_service_ref("service://twinerd.com/heyasa/llm-pool/vm-01-llm")
        self.assertEqual(svc.scope, scope)
        self.assertEqual(svc.tier, "project")

    def test_workspace_and_user_tiers(self) -> None:
        workspace = parse_scope("scope://twinerd.com/heyasa/llm-pool/vm-01")
        user = parse_scope("scope://twinerd.com/heyasa/llm-pool/vm-01/tom")
        self.assertEqual(workspace.tier, "workspace")
        self.assertEqual(user.tier, "user")
        self.assertEqual(workspace.parent, parse_scope("scope://twinerd.com/heyasa/llm-pool"))
        self.assertEqual(user.parent, workspace)
        self.assertTrue(workspace.is_ancestor_of(user))
        self.assertEqual(
            parse_project_path("twinerd.com/heyasa/llm-pool/vm-01/tom"), user
        )
        ws_service = parse_service_ref(
            "service://twinerd.com/heyasa/llm-pool/vm-01/novnc"
        )
        user_service = parse_service_ref(
            "service://twinerd.com/heyasa/llm-pool/vm-01/tom/llm"
        )
        self.assertEqual(ws_service.scope, workspace)
        self.assertEqual(ws_service.tier, "workspace")
        self.assertEqual(user_service.scope, user)
        self.assertEqual(user_service.tier, "user")

    def test_rejects_skipped_tier_and_overflow(self) -> None:
        with self.assertRaises(ScopeError) as ctx:
            parse_scope("scope://a/b/c/d/e/f")
        self.assertEqual(ctx.exception.code, "SCOPE-URI-001")
        with self.assertRaises(ScopeError) as ctx2:
            parse_service_ref("service://a/b/c/d/e/f/g")
        self.assertEqual(ctx2.exception.code, "SCOPE-URI-002")

    def test_devices_belong_to_an_account(self) -> None:
        owner = "pa_0123456789abcdef01234567"
        device = parse_device_ref(f"device://{owner}/lenovo-t14")
        self.assertEqual((device.account, device.device), (owner, "lenovo-t14"))
        self.assertEqual(parse_device_ref(device.uri), device)
        for wrong in (
            "device://tom/lenovo",
            f"device://{owner}",
            f"device://{owner}/lenovo/extra",
            f"device://{owner}/Lenovo",
            f"device://{owner}/lenovo-",
            f"scope://{owner}/lenovo",
            None,
        ):
            with self.assertRaises(ScopeError) as ctx:
                parse_device_ref(wrong)
            self.assertEqual(ctx.exception.code, "SCOPE-URI-003")

    def test_rejects_secret_prefixes_and_keys(self) -> None:
        with self.assertRaises(ScopeError) as ctx:
            assert_secret_free({"note": "pa_at_1234567890abcdef"})
        self.assertEqual(ctx.exception.code, "SCOPE-SECRET-001")
        with self.assertRaises(ScopeError) as ctx2:
            assert_secret_free({"custom_api_key": "secret"})
        self.assertEqual(ctx2.exception.code, "SCOPE-SECRET-001")

    def test_node_esm_parity(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node not installed")
        script = f"""
import * as ref from {json.dumps((STANDARD_DIR / "reference.mjs").as_uri())};
const s = ref.parseScope("scope://twinerd.com/heyasa/llm-pool");
const p = ref.parseProjectPath("twinerd.com/heyasa/llm-pool");
const ws = ref.parseScope("scope://twinerd.com/heyasa/llm-pool/vm-01");
const user = ref.parseScope("scope://twinerd.com/heyasa/llm-pool/vm-01/tom");
const svc = ref.parseServiceRef("service://twinerd.com/heyasa/llm-pool/vm-01/tom/llm");
if (s.uri !== p.uri || svc.scope.uri !== user.uri) process.exit(2);
if (ws.tier !== "workspace" || user.tier !== "user" || svc.tier !== "user") process.exit(5);
if (!ws.isAncestorOf(user) || user.parent.uri !== ws.uri) process.exit(6);
const device = ref.parseDeviceRef("device://pa_0123456789abcdef01234567/lenovo");
if (device.uri !== "device://pa_0123456789abcdef01234567/lenovo") process.exit(7);
for (const wrong of ["device://tom/lenovo", device.uri + "-", device.uri + "/x", null]) {{
  let code = "";
  try {{ ref.parseDeviceRef(wrong); }} catch (e) {{ code = e.code; }}
  if (code !== "SCOPE-URI-003") process.exit(8);
}}
let errCode = "";
try {{ ref.parseProjectPath("twinerd.com/../llm-pool"); }} catch (e) {{ errCode = e.code; }}
if (errCode !== "SCOPE-PATH-001") process.exit(3);
let secCode = "";
try {{ ref.assertSecretFree({{ api_token: "abc" }}); }} catch (e) {{ secCode = e.code; }}
if (secCode !== "SCOPE-SECRET-001") process.exit(4);
console.log(JSON.stringify({{ ok: true, uri: s.uri, service: svc.uri }}));
"""
        proc = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])

    def test_local_adopter_regex_parity(self) -> None:
        prepanel_ref = Path("/home/tom/github/twinerd/prepanel/src/prepanel/service_ref.py")
        if not prepanel_ref.is_file():
            self.skipTest("local prepanel checkout unavailable")
        text = prepanel_ref.read_text(encoding="utf-8")
        self.assertIn(r"[a-z0-9][a-z0-9.-]{0,62}", text)
        self.assertIn(r"[a-z0-9][a-z0-9-]{0,62}", text)


if __name__ == "__main__":
    unittest.main()
