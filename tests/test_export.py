"""Scope selection, export grants and field visibility are separate (SC-02)."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))

from reference import ScopeError, check_export, create_export, validate_visibility  # noqa: E402

SCOPE = "scope://example.com/studio/offer"
NOW = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)
VISIBILITY = {
    "schema": "wellmanifest.scope/visibility/v1",
    "scope": SCOPE,
    "fields": {
        "title": ["client", "contractor"],
        "variants": ["client", "contractor"],
        "price": ["client", "contractor"],
        "internal_cost": ["contractor"],
        "margin": ["contractor"],
        "notes": [],
    },
}
RECORD = {
    "title": "Kitchen",
    "margin": 0.31,
    "notes": "nobody",
    "variants": [{"price": 9500, "internal_cost": 6500}, {"price": 12000, "margin": 0.4}],
}
GRANT = {
    "grant_id": "grant-0001",
    "scope": SCOPE,
    "audience": "client",
    "operation": "export",
    "expires_at": "2026-12-24T10:00:00Z",
}


def export(record=RECORD, visibility=VISIBILITY, grant=GRANT, scope=SCOPE, audience="client", now=NOW):
    return create_export(
        record, scope=scope, audience=audience, visibility=visibility, grant=grant, now=now
    )


class ExportTests(unittest.TestCase):
    def assertCode(self, code, call, *args, **kwargs):
        with self.assertRaises(ScopeError) as ctx:
            call(*args, **kwargs)
        self.assertEqual(code, ctx.exception.code, str(ctx.exception))
        return str(ctx.exception)

    def test_client_export_has_no_contractor_field_at_any_depth(self) -> None:
        before = copy.deepcopy((RECORD, VISIBILITY, GRANT))
        document = export()
        self.assertEqual(
            {"title": "Kitchen", "variants": [{"price": 9500}, {"price": 12000}]}, document["data"]
        )
        text = json.dumps(document)
        for hidden in ("margin", "internal_cost", "notes", "6500", "0.31", "nobody"):
            self.assertNotIn(hidden, text)
        check_export(document, VISIBILITY)
        self.assertEqual(before, (RECORD, VISIBILITY, GRANT))

    def test_contractor_needs_a_contractor_grant(self) -> None:
        self.assertCode("SCOPE-GRANT-001", export, audience="contractor")
        document = export(audience="contractor", grant={**GRANT, "audience": "contractor"})
        self.assertEqual(0.31, document["data"]["margin"])
        self.assertNotIn("notes", document["data"])

    def test_owner_audience_needs_an_owner_grant_and_isolates_other_audiences(self) -> None:
        owner_vis = {
            "schema": "wellmanifest.scope/visibility/v1",
            "scope": SCOPE,
            "fields": {
                "title": ["client", "contractor", "owner"],
                "internal_cost": ["contractor", "owner"],
                "audit_notes": ["owner"],
                "notes": [],
            },
        }
        validate_visibility(owner_vis)
        record = {
            "title": "Kitchen",
            "internal_cost": 6500,
            "audit_notes": "owner-only review",
            "notes": "nobody",
        }
        for wrong_grant in (GRANT, {**GRANT, "audience": "contractor"}):
            with self.subTest(wrong_grant=wrong_grant["audience"]):
                self.assertCode(
                    "SCOPE-GRANT-001",
                    export,
                    record=record,
                    visibility=owner_vis,
                    audience="owner",
                    grant=wrong_grant,
                )
        owner_doc = export(
            record=record,
            visibility=owner_vis,
            audience="owner",
            grant={**GRANT, "audience": "owner"},
        )
        self.assertEqual("owner", owner_doc["audience"])
        self.assertEqual("owner-only review", owner_doc["data"]["audit_notes"])
        self.assertEqual(6500, owner_doc["data"]["internal_cost"])
        self.assertNotIn("notes", owner_doc["data"])
        check_export(owner_doc, owner_vis)
        for other_aud in ("client", "contractor"):
            other_doc = export(
                record=record,
                visibility=owner_vis,
                audience=other_aud,
                grant={**GRANT, "audience": other_aud},
            )
            self.assertNotIn("audit_notes", other_doc["data"])
            self.assertNotIn("owner-only review", json.dumps(other_doc))
        synthetic_secret = "sk" + "-ant-example"
        self.assertCode(
            "SCOPE-SECRET-001",
            export,
            record={"title": synthetic_secret},
            visibility=owner_vis,
            audience="owner",
            grant={**GRANT, "audience": "owner"},
        )

    def test_a_scope_uri_alone_gives_nothing(self) -> None:
        for wrong in (None, {}, SCOPE, {"scope": SCOPE}):
            with self.subTest(grant=wrong):
                self.assertCode("SCOPE-GRANT-001", export, grant=wrong)

    def test_grant_must_match_exactly_and_be_current(self) -> None:
        changes = {
            "parent scope": {"scope": "scope://example.com/studio/other"},
            "narrower scope": {"scope": SCOPE + "/team"},
            "operation": {"operation": "read"},
            "audience": {"audience": "contractor"},
            "grant id": {"grant_id": "x"},
            "expired": {"expires_at": "2026-12-24T09:00:00Z"},
            "no expiry": {"expires_at": None},
            "local time": {"expires_at": "2026-12-24T10:00:00"},
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertCode("SCOPE-GRANT-001", export, grant={**GRANT, **change})
        self.assertCode("SCOPE-GRANT-001", export, scope=SCOPE + "/team")
        self.assertCode("SCOPE-GRANT-001", export, now=NOW + timedelta(hours=2))

    def test_unclassified_field_stops_the_export(self) -> None:
        for record in ({**RECORD, "discount": 5}, {"variants": [{"price": 1, "discount": 5}]}):
            with self.subTest(record=record):
                message = self.assertCode("SCOPE-VISIBILITY-001", export, record=record)
                self.assertIn("discount", message)

    def test_visibility_of_another_project_does_not_apply(self) -> None:
        other = {**VISIBILITY, "scope": "scope://example.com/studio/other"}
        self.assertCode("SCOPE-VISIBILITY-001", export, visibility=other)
        self.assertCode("SCOPE-VISIBILITY-001", check_export, export(), other)

    def test_project_visibility_applies_to_its_workspace(self) -> None:
        team = SCOPE + "/team"
        document = export(scope=team, grant={**GRANT, "scope": team})
        self.assertEqual(team, document["scope"])
        check_export(document, VISIBILITY)

    def test_changed_export_is_detected(self) -> None:
        for change in ({"margin": 0.31}, {"variants": [{"internal_cost": 1}]}, {"discount": 5}):
            document = export()
            document["data"].update(change)
            with self.subTest(change=change):
                self.assertCode("SCOPE-VISIBILITY-001", check_export, document, VISIBILITY)

    def test_secret_is_rejected_even_when_visible(self) -> None:
        self.assertCode("SCOPE-SECRET-001", export, record={"title": "sk-ant-example"})

    def test_visibility_profile_is_closed(self) -> None:
        changes = (
            {"fields": {}},
            {"fields": {"price": "client"}},
            {"fields": {"price": ["public"]}},
            {"fields": {"price": ["client", "client"]}},
            {"fields": {"Price": ["client"]}},
            {"extra": True},
        )
        for change in changes:
            with self.subTest(change=change):
                self.assertCode("SCOPE-VISIBILITY-001", validate_visibility, {**VISIBILITY, **change})

    def test_command_checks_an_export_against_its_profile(self) -> None:
        leaking = export()
        leaking["data"]["margin"] = 0.31
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "visibility.json").write_text(json.dumps(VISIBILITY), encoding="utf-8")
            for name, document, code in (("good", export(), 0), ("leak", leaking, 1)):
                path = root / f"{name}.json"
                path.write_text(json.dumps(document), encoding="utf-8")
                result = subprocess.run(
                    [
                        sys.executable, str(ROOT / "standard/conformance.py"),
                        "--file", str(path), "--visibility", str(root / "visibility.json"),
                    ],
                    capture_output=True, text=True, timeout=30,
                )
                with self.subTest(name):
                    self.assertEqual(code, result.returncode, result.stderr)
            self.assertIn("SCOPE-VISIBILITY-001", result.stderr)


if __name__ == "__main__":
    unittest.main()
