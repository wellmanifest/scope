# SPDX-License-Identifier: Apache-2.0
"""Tests for composable read-only Scope return receipt export and verification."""

from __future__ import annotations

import copy
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))

from reference import ScopeError
from return_receipt import (
    RETURN_RECEIPT_SCHEMA,
    VERIFICATION_SCHEMA,
    canonical_sha256,
    export_return_receipt,
    render_return_verification_markdown,
    verify_return_receipt,
)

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
        "internal_notes": ["contractor"],
    },
}


def _grant(audience: str = "client", **overrides) -> dict:
    doc = {
        "grant_id": "grant-return-001",
        "scope": SCOPE,
        "audience": audience,
        "operation": "export",
        "expires_at": "2026-12-29T10:00:00Z",
    }
    doc.update(overrides)
    return doc


def _payload(*, local_complete: bool = True, **overrides) -> dict:
    doc = {
        "snapshots": {
            "base": {"revision": "a" * 40, "complete": True},
            "local": {"revision": "b" * 40, "complete": local_complete},
            "incoming": {"revision": "c" * 40, "complete": True},
        },
        "decisions": [
            {
                "dedupe_key": "scope:demo/1",
                "outcome": "KEEP_LOCAL",
                "evidence_hashes": ["e" * 64],
                "gap_codes": ["GAP-001"],
                "internal_notes": "private operator rationale",
            }
        ],
    }
    doc.update(overrides)
    return doc


class ReturnReceiptTests(unittest.TestCase):
    def _assert_hold(self, doc: dict) -> None:
        self.assertIs(doc["authority"], False)
        self.assertIs(doc["auto_import"], False)
        self.assertIs(doc["execution_allowed"], False)
        self.assertEqual(doc["production_gate"], "HOLD")

    def test_client_export_redacts_internal_notes_and_verifies_pass(self) -> None:
        payload = _payload()
        before = copy.deepcopy(payload)
        receipt = export_return_receipt(
            payload,
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )
        self.assertEqual(payload, before)
        self.assertEqual(receipt["schema"], RETURN_RECEIPT_SCHEMA)
        self._assert_hold(receipt)
        self.assertNotIn("internal_notes", receipt["export"]["data"]["decisions"][0])
        prov = receipt["provenance"]
        self.assertTrue(prov["redaction_applied"])
        self.assertNotEqual(prov["source_sha256"], prov["exported_sha256"])

        checked = verify_return_receipt(
            receipt,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
            expected_source_sha256=canonical_sha256(before),
        )
        self.assertEqual(checked["schema"], VERIFICATION_SCHEMA)
        self.assertEqual(checked["status"], "PASS")
        self.assertTrue(checked["valid"])
        self.assertIs(checked["acceptance_granted"], False)
        self._assert_hold(checked)

        # Deterministic digest.
        checked_again = verify_return_receipt(
            copy.deepcopy(receipt),
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
            expected_source_sha256=canonical_sha256(before),
        )
        self.assertEqual(checked["receipt_digest"], checked_again["receipt_digest"])

    def test_contractor_export_preserves_full_payload_without_redaction(self) -> None:
        payload = _payload()
        receipt = export_return_receipt(
            payload,
            scope=SCOPE,
            audience="contractor",
            visibility=VISIBILITY,
            grant=_grant("contractor"),
            now=NOW,
        )
        prov = receipt["provenance"]
        self.assertFalse(prov["redaction_applied"])
        self.assertEqual(prov["source_sha256"], prov["exported_sha256"])
        self.assertEqual(
            receipt["export"]["data"]["decisions"][0]["internal_notes"],
            "private operator rationale",
        )
        checked = verify_return_receipt(
            receipt,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="contractor",
            expected_source_sha256=prov["source_sha256"],
        )
        self.assertEqual(checked["status"], "PASS")
        self.assertTrue(checked["valid"])

    def test_reuses_scope_grant_visibility_and_secret_errors(self) -> None:
        with self.assertRaises(ScopeError) as expired:
            export_return_receipt(
                _payload(),
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW + timedelta(hours=2),
            )
        self.assertEqual(expired.exception.code, "SCOPE-GRANT-001")

        with self.assertRaises(ScopeError) as wrong_audience:
            export_return_receipt(
                _payload(),
                scope=SCOPE,
                audience="contractor",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
            )
        self.assertEqual(wrong_audience.exception.code, "SCOPE-GRANT-001")

        with self.assertRaises(ScopeError) as secret:
            export_return_receipt(
                {"dedupe_key": "sk-ant-example"},
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
            )
        self.assertEqual(secret.exception.code, "SCOPE-SECRET-001")

        with self.assertRaises(ScopeError) as unclassified:
            export_return_receipt(
                {"unclassified_field": "x"},
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
            )
        self.assertEqual(unclassified.exception.code, "SCOPE-VISIBILITY-001")

    def test_authority_and_redaction_declaration_guards(self) -> None:
        for flag in ("authority", "auto_import", "execution_allowed"):
            with self.subTest(flag=flag), self.assertRaises(ScopeError) as ctx:
                export_return_receipt(
                    {flag: True},
                    scope=SCOPE,
                    audience="client",
                    visibility=VISIBILITY,
                    grant=_grant("client"),
                    now=NOW,
                )
            self.assertEqual(ctx.exception.code, "SCOPE-RETURN-001")

        with self.assertRaises(ScopeError) as ctx:
            export_return_receipt(
                _payload(),
                scope=SCOPE,
                audience="client",
                visibility=VISIBILITY,
                grant=_grant("client"),
                now=NOW,
                redaction_applied=False,
            )
        self.assertEqual(ctx.exception.code, "SCOPE-RETURN-001")

    def test_verifier_detects_tampering_hidden_fields_and_mismatches(self) -> None:
        base = export_return_receipt(
            _payload(),
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )

        # Data tampering.
        tampered = copy.deepcopy(base)
        tampered["export"]["data"]["decisions"][0]["outcome"] = "REVIEW_UPDATE"
        res = verify_return_receipt(
            tampered, visibility=VISIBILITY, expected_scope=SCOPE, expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("exported_digest_mismatch", res["findings"])

        # Hidden field injected.
        leaked = copy.deepcopy(base)
        leaked["export"]["data"]["decisions"][0]["internal_notes"] = "leak"
        res = verify_return_receipt(
            leaked, visibility=VISIBILITY, expected_scope=SCOPE, expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("scope_export_error:SCOPE-VISIBILITY-001", res["findings"])

        # Authority elevation / gate flip.
        elevated = copy.deepcopy(base)
        elevated["authority"] = True
        elevated["production_gate"] = "ALLOW"
        res = verify_return_receipt(
            elevated, visibility=VISIBILITY, expected_scope=SCOPE, expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("authority_violation", res["findings"])

        # Scope, audience, and source digest mismatches.
        res = verify_return_receipt(
            base,
            visibility=VISIBILITY,
            expected_scope="scope://github.com/demo/other",
            expected_audience="contractor",
            expected_source_sha256="0" * 64,
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("scope_mismatch", res["findings"])
        self.assertIn("audience_mismatch", res["findings"])
        self.assertIn("source_digest_mismatch", res["findings"])

        # Unacknowledged redaction.
        unack = copy.deepcopy(base)
        unack["provenance"]["redaction_applied"] = False
        res = verify_return_receipt(
            unack, visibility=VISIBILITY, expected_scope=SCOPE, expected_audience="client",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("unacknowledged_redaction", res["findings"])

    def test_incomplete_snapshot_returns_unknown_until_allowed(self) -> None:
        receipt = export_return_receipt(
            _payload(local_complete=False),
            scope=SCOPE,
            audience="client",
            visibility=VISIBILITY,
            grant=_grant("client"),
            now=NOW,
        )
        unknown = verify_return_receipt(
            receipt, visibility=VISIBILITY, expected_scope=SCOPE, expected_audience="client",
        )
        self.assertEqual(unknown["status"], "UNKNOWN")
        self.assertFalse(unknown["valid"])
        self.assertIn("incomplete_snapshot", unknown["findings"])
        self._assert_hold(unknown)

        allowed = verify_return_receipt(
            receipt,
            visibility=VISIBILITY,
            expected_scope=SCOPE,
            expected_audience="client",
            require_complete=False,
        )
        self.assertEqual(allowed["status"], "PASS")
        self.assertTrue(allowed["valid"])

    def test_owner_audience_return_receipt_roundtrip_and_isolation(self) -> None:
        owner_vis = copy.deepcopy(VISIBILITY)
        for key in owner_vis["fields"]:
            owner_vis["fields"][key] = sorted({*owner_vis["fields"][key], "owner"})
        receipt = export_return_receipt(
            _payload(),
            scope=SCOPE,
            audience="owner",
            visibility=owner_vis,
            grant=_grant("owner"),
            now=NOW,
        )
        ok = verify_return_receipt(
            receipt,
            visibility=owner_vis,
            expected_scope=SCOPE,
            expected_audience="owner",
        )
        self.assertEqual(ok["status"], "PASS")
        self.assertTrue(ok["valid"])
        self._assert_hold(ok)

        mismatch = verify_return_receipt(
            receipt,
            visibility=owner_vis,
            expected_scope=SCOPE,
            expected_audience="contractor",
        )
        self.assertEqual(mismatch["status"], "FAIL")
        self.assertFalse(mismatch["valid"])
        self.assertIn("audience_mismatch", mismatch["findings"])

    def test_render_return_verification_markdown_deterministic_and_fail_closed(self) -> None:
        owner_vis = copy.deepcopy(VISIBILITY)
        for key in owner_vis["fields"]:
            owner_vis["fields"][key] = sorted({*owner_vis["fields"][key], "owner"})
        receipt = export_return_receipt(
            _payload(),
            scope=SCOPE,
            audience="owner",
            visibility=owner_vis,
            grant=_grant("owner"),
            now=NOW,
        )
        ok = verify_return_receipt(
            receipt, visibility=owner_vis, expected_scope=SCOPE, expected_audience="owner",
        )
        md = render_return_verification_markdown(ok)
        self.assertEqual(md, render_return_verification_markdown(ok))
        self.assertIn("# Scope Return Receipt Verification", md)
        self.assertIn(ok["receipt_digest"], md)
        self.assertIn("## Provenance", md)
        self.assertIn("## Findings", md)
        self.assertIn("_none_", md)
        self.assertIn("`production_gate`: `HOLD`", md)

        # Fail/unknown + pipe/newline escaping
        bad_findings = ["scope_mismatch|pipe\nbreak"]
        summary_fail = {
            "status": "FAIL",
            "scope": SCOPE,
            "audience": "owner",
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
        fail_md = render_return_verification_markdown(fail_report)
        self.assertIn(r"scope_mismatch\|pipe break", fail_md)

        # Security scan fail-closed checks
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
                render_return_verification_markdown(unsafe_report)

        with self.assertRaises(ValueError):
            render_return_verification_markdown({"schema": "wrong/v1"})
        with self.assertRaises(ValueError):
            render_return_verification_markdown({**ok, "production_gate": "GO"})
        with self.assertRaises(ValueError):
            render_return_verification_markdown({**ok, "receipt_digest": "0" * 64})


if __name__ == "__main__":
    unittest.main()
