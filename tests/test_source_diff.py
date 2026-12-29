# SPDX-License-Identifier: Apache-2.0
"""Tests for Scope-audience-gated 3-version source diff builder and verifier."""

from __future__ import annotations

import copy
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))

from reference import ScopeError
from return_receipt import canonical_sha256
from source_diff import (
    SOURCE_DIFF_SCHEMA,
    SOURCE_DIFF_VERIFICATION_SCHEMA,
    build_source_diff,
    render_source_diff_verification_markdown,
    verify_source_diff,
)

SCOPE = "scope://github.com/demo/project"
NOW = datetime(2026, 12, 29, 10, 0, tzinfo=UTC)
VISIBILITY = {
    "schema": "wellmanifest.scope/visibility/v1",
    "scope": SCOPE,
    "fields": {
        "title": ["client", "contractor", "owner"],
        "status": ["client", "contractor", "owner"],
        "complete": ["client", "contractor", "owner"],
        "internal_notes": ["contractor", "owner"],
        "owner_audit": ["owner"],
    },
}


def _grant(audience: str = "client", **overrides) -> dict:
    doc = {
        "grant_id": "grant-diff-001",
        "scope": SCOPE,
        "audience": audience,
        "operation": "export",
        "expires_at": "2026-12-29T11:00:00Z",
    }
    doc.update(overrides)
    return doc


def _versions(*, incoming_complete: bool = True) -> dict[str, dict]:
    return {
        "base": {
            "title": "Initial plan",
            "status": "open",
            "complete": True,
            "internal_notes": "base operator note",
            "owner_audit": "owner-base-approval",
        },
        "local": {
            "title": "Local plan revision",
            "status": "open",
            "complete": True,
            "internal_notes": "local operator note",
            "owner_audit": "owner-local-approval",
        },
        "incoming": {
            "title": "Incoming plan revision",
            "status": "review",
            "complete": incoming_complete,
            "internal_notes": "incoming operator note",
            "owner_audit": "owner-incoming-approval",
        },
    }


class SourceDiffTests(unittest.TestCase):
    def _assert_hold(self, doc: dict) -> None:
        self.assertIs(doc["authority"], False)
        self.assertIs(doc["auto_import"], False)
        self.assertIs(doc["execution_allowed"], False)
        self.assertEqual(doc["production_gate"], "HOLD")

    def test_audience_gating_across_client_contractor_and_owner(self) -> None:
        raw = _versions()
        before = copy.deepcopy(raw)
        expected_raw = {name: canonical_sha256(doc) for name, doc in before.items()}

        client_diff = build_source_diff(
            raw,
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
            expected_raw_sha256=expected_raw,
        )
        self.assertEqual(raw, before)
        self.assertEqual(client_diff["schema"], SOURCE_DIFF_SCHEMA)
        self.assertEqual(client_diff["status"], "DIFF_READY")
        self.assertTrue(client_diff["changed"])
        self.assertEqual(client_diff["available_versions"], ["base", "local", "incoming"])
        self.assertEqual(client_diff["missing_versions"], [])
        self.assertEqual(client_diff["incomplete_versions"], [])
        self._assert_hold(client_diff)

        client_blob = "\n".join(v for v in client_diff["diffs"].values() if v is not None)
        self.assertIn("Local plan revision", client_blob)
        self.assertNotIn("internal_notes", client_blob)
        self.assertNotIn("operator note", client_blob)
        self.assertNotIn("owner_audit", client_blob)
        self.assertNotIn("owner-local-approval", client_blob)
        self.assertTrue(client_diff["provenance"]["redaction_applied"])
        self.assertNotEqual(
            client_diff["provenance"]["source_sha256"],
            client_diff["provenance"]["exported_sha256"],
        )

        contractor_diff = build_source_diff(
            raw,
            scope=SCOPE,
            audience="contractor",
            visibility=VISIBILITY,
            grant=_grant("contractor"),
            now=NOW,
        )
        contractor_blob = "\n".join(v for v in contractor_diff["diffs"].values() if v is not None)
        self.assertIn("internal_notes", contractor_blob)
        self.assertIn("local operator note", contractor_blob)
        self.assertNotIn("owner_audit", contractor_blob)
        self.assertNotIn("owner-incoming-approval", contractor_blob)
        self.assertTrue(contractor_diff["provenance"]["redaction_applied"])

        owner_diff = build_source_diff(
            raw,
            scope=SCOPE,
            audience="owner",
            visibility=VISIBILITY,
            grant=_grant("owner"),
            now=NOW,
        )
        owner_blob = "\n".join(v for v in owner_diff["diffs"].values() if v is not None)
        self.assertIn("internal_notes", owner_blob)
        self.assertIn("owner_audit", owner_blob)
        self.assertIn("owner-incoming-approval", owner_blob)
        self.assertFalse(owner_diff["provenance"]["redaction_applied"])
        self.assertEqual(
            owner_diff["provenance"]["source_sha256"],
            owner_diff["provenance"]["exported_sha256"],
        )

        for audience, diff_doc in (
            ("client", client_diff),
            ("contractor", contractor_diff),
            ("owner", owner_diff),
        ):
            with self.subTest(audience=audience):
                checked = verify_source_diff(
                    diff_doc,
                    visibility=VISIBILITY,
                    expected_scope=SCOPE,
                    expected_audience=audience,
                    expected_source_sha256=expected_raw,
                )
                self.assertEqual(checked["schema"], SOURCE_DIFF_VERIFICATION_SCHEMA)
                self.assertEqual(checked["status"], "PASS")
                self.assertTrue(checked["valid"])
                self.assertIs(checked["acceptance_granted"], False)
                self._assert_hold(checked)

                again = verify_source_diff(
                    copy.deepcopy(diff_doc),
                    visibility=VISIBILITY,
                    expected_scope=SCOPE,
                    expected_audience=audience,
                    expected_source_sha256=expected_raw,
                )
                self.assertEqual(checked["receipt_digest"], again["receipt_digest"])

    def test_expected_raw_sha_mismatch_and_size_limit(self) -> None:
        raw = _versions()
        with self.assertRaises(ScopeError) as mismatch:
            build_source_diff(
                raw,
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
                expected_raw_sha256={"base": "0" * 64},
            )
        self.assertEqual(mismatch.exception.code, "SCOPE-DIFF-001")

        with self.assertRaises(ScopeError) as missing_expected:
            build_source_diff(
                {"base": raw["base"], "local": raw["local"], "incoming": None},
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
                expected_raw_sha256={"incoming": "a" * 64},
            )
        self.assertEqual(missing_expected.exception.code, "SCOPE-DIFF-001")

        with self.assertRaises(ScopeError) as too_large:
            build_source_diff(
                raw,
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
                max_source_bytes=16,
            )
        self.assertEqual(too_large.exception.code, "SCOPE-DIFF-001")

    def test_scope_errors_and_authority_guards_propagate(self) -> None:
        raw = _versions()
        with self.assertRaises(ScopeError) as expired:
            build_source_diff(
                raw,
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW + timedelta(hours=2),
            )
        self.assertEqual(expired.exception.code, "SCOPE-GRANT-001")

        with self.assertRaises(ScopeError) as wrong_audience:
            build_source_diff(
                raw,
                scope=SCOPE,
                audience="contractor",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
            )
        self.assertEqual(wrong_audience.exception.code, "SCOPE-GRANT-001")

        with self.assertRaises(ScopeError) as unclassified:
            build_source_diff(
                {"base": {"unclassified": "value"}},
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
            )
        self.assertEqual(unclassified.exception.code, "SCOPE-VISIBILITY-001")

        secret_value = "sk" + "-ant-synthetic-0000"
        with self.assertRaises(ScopeError) as secret:
            build_source_diff(
                {"base": {"title": secret_value}},
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
            )
        self.assertEqual(secret.exception.code, "SCOPE-SECRET-001")

        for flag in ("authority", "auto_import", "execution_allowed"):
            with self.subTest(flag=flag), self.assertRaises(ScopeError) as ctx:
                build_source_diff(
                    {"base": {flag: True}},
                    scope=SCOPE,
                    audience="client",
                    visibility=VISIBILITY,
                    grant=_grant("client"),
                    now=NOW,
                )
            self.assertEqual(ctx.exception.code, "SCOPE-DIFF-001")

    def test_unchanged_and_incomplete_versions(self) -> None:
        same = copy.deepcopy(_versions()["base"])
        unchanged = build_source_diff(
            {"base": same, "local": copy.deepcopy(same), "incoming": copy.deepcopy(same)},
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )
        self.assertEqual(unchanged["status"], "UNCHANGED")
        self.assertFalse(unchanged["changed"])
        self.assertEqual(
            unchanged["diffs"],
            {"base_to_local": "", "base_to_incoming": "", "local_to_incoming": ""},
        )
        self.assertEqual(
            verify_source_diff(
                unchanged,
                visibility=VISIBILITY,
                expected_scope=SCOPE,
                expected_audience="client",
            )["status"],
            "PASS",
        )

        partial = build_source_diff(
            {"base": _versions()["base"], "local": _versions()["local"], "incoming": None},
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )
        self.assertEqual(partial["status"], "UNKNOWN")
        self.assertEqual(partial["missing_versions"], ["incoming"])
        self.assertIsNone(partial["diffs"]["base_to_incoming"])
        self.assertIsNone(partial["diffs"]["local_to_incoming"])
        self.assertIsNotNone(partial["diffs"]["base_to_local"])

        strict = verify_source_diff(
            partial,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
            require_complete=True,
        )
        self.assertEqual(strict["status"], "UNKNOWN")
        self.assertIn("incomplete_source_versions", strict["findings"])

        relaxed = verify_source_diff(
            partial,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
            require_complete=False,
        )
        self.assertEqual(relaxed["status"], "PASS")

        incomplete_flag = build_source_diff(
            _versions(incoming_complete=False),
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )
        self.assertEqual(incomplete_flag["status"], "UNKNOWN")
        self.assertEqual(incomplete_flag["incomplete_versions"], ["incoming"])
        checked_inc = verify_source_diff(
            incomplete_flag,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
            require_complete=True,
        )
        self.assertEqual(checked_inc["status"], "UNKNOWN")
        self.assertIn("incomplete_snapshot", checked_inc["findings"])
        self.assertEqual(
            verify_source_diff(
                incomplete_flag,
                visibility=VISIBILITY,
                expected_scope=SCOPE,
                expected_audience="client",
                require_complete=False,
            )["status"],
            "PASS",
        )

    def test_verifier_detects_tampering_and_leaks(self) -> None:
        base = build_source_diff(
            _versions(),
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )

        # Modified diff text.
        bad_diff = copy.deepcopy(base)
        bad_diff["diffs"]["base_to_local"] += "+tampered line\n"
        res = verify_source_diff(
            bad_diff,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("diff_mismatch", res["findings"])

        # Unredacted leak injected into diff text.
        leak_diff = copy.deepcopy(base)
        leak_diff["diffs"]["base_to_local"] += '+  "internal_notes": "leak"\n'
        res = verify_source_diff(
            leak_diff,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("diff_mismatch", res["findings"])

        # Tampered export data.
        bad_data = copy.deepcopy(base)
        bad_data["exports"]["local"]["data"]["title"] = "Tampered title"
        res = verify_source_diff(
            bad_data,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("exported_digest_mismatch", res["findings"])

        # Hidden field injected into export data.
        hidden = copy.deepcopy(base)
        hidden["exports"]["local"]["data"]["internal_notes"] = "private leak"
        res = verify_source_diff(
            hidden,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("scope_export_error:SCOPE-VISIBILITY-001", res["findings"])

        # Unacknowledged redaction.
        unack = copy.deepcopy(base)
        unack["provenance"]["versions"]["base"]["redaction_applied"] = False
        unack["provenance"]["redaction_applied"] = False
        res = verify_source_diff(
            unack,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("unacknowledged_redaction", res["findings"])

        # Authority violation and scope/audience mismatch.
        auth = copy.deepcopy(base)
        auth["execution_allowed"] = True
        res = verify_source_diff(
            auth,
            visibility=VISIBILITY,
            expected_scope="scope://github.com/other/project",
            expected_audience="owner",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("authority_violation", res["findings"])
        self.assertIn("scope_mismatch", res["findings"])
        self.assertIn("audience_mismatch", res["findings"])

        with self.assertRaises(TypeError):
            verify_source_diff(
                base,
                visibility=VISIBILITY,
                expected_scope=SCOPE,
                expected_audience="client",
                require_complete="yes",  # type: ignore[arg-type]
            )

    def test_render_source_diff_verification_markdown_deterministic_and_fail_closed(self) -> None:
        base = build_source_diff(
            _versions(),
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )
        ok = verify_source_diff(
            base, visibility=VISIBILITY, expected_scope=SCOPE, expected_audience="client",
        )
        md = render_source_diff_verification_markdown(ok)
        self.assertEqual(md, render_source_diff_verification_markdown(ok))
        self.assertIn("# Scope Source Diff Verification", md)
        self.assertIn(ok["receipt_digest"], md)
        self.assertIn("## Provenance", md)
        self.assertIn("## Findings", md)
        self.assertIn("_none_", md)
        self.assertIn("`production_gate`: `HOLD`", md)

        bad_findings = ["scope_mismatch|pipe\nbreak"]
        summary_fail = {
            "status": "FAIL",
            "scope": SCOPE,
            "audience": "client",
            "source_sha256": "a" * 64,
            "exported_sha256": "b" * 64,
            "redaction_applied": True,
            "findings": bad_findings,
        }
        fail_report = {
            **ok,
            "status": "FAIL",
            "valid": False,
            "source_sha256": "a" * 64,
            "exported_sha256": "b" * 64,
            "redaction_applied": True,
            "findings": tuple(bad_findings),
            "receipt_digest": canonical_sha256(summary_fail),
        }
        self.assertIn(r"scope_mismatch\|pipe break", render_source_diff_verification_markdown(fail_report))

        for unsafe_val in (
            "s" + "k-" + ("Z" * 24),
            "/h" + "ome/alice/secret.txt",
            "4111" + (" 1111" * 3),
        ):
            unsafe_summary = {**summary_fail, "findings": [unsafe_val]}
            unsafe_report = {
                **fail_report,
                "findings": (unsafe_val,),
                "receipt_digest": canonical_sha256(unsafe_summary),
            }
            with self.assertRaises(ValueError):
                render_source_diff_verification_markdown(unsafe_report)

        with self.assertRaises(ValueError):
            render_source_diff_verification_markdown({"schema": "wrong/v1"})
        with self.assertRaises(ValueError):
            render_source_diff_verification_markdown({**ok, "production_gate": "GO"})
        with self.assertRaises(ValueError):
            render_source_diff_verification_markdown({**ok, "receipt_digest": "0" * 64})


if __name__ == "__main__":
    unittest.main()
