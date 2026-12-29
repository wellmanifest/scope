# SPDX-License-Identifier: Apache-2.0
"""Tests for opt-in read-only local session metadata collector (Atlas r6.58 item 6)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from local_session_metadata import (
    DEFAULT_CADENCE_SECONDS,
    DEFAULT_LOOKBACK_SECONDS,
    LOCAL_SESSION_METADATA_SCHEMA,
    collect_local_session_metadata,
    render_local_session_metadata_markdown,
)
from session_continuity import evaluate_session_continuity

WS = "2026-12-29T14:50:00Z"
WE = "2026-12-29T14:56:00Z"
REPO = "wellmanifest/scope"


def _write_lease(leases_dir: Path, name: str, payload: dict[str, object]) -> Path:
    path = leases_dir / name
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _make_lease(
    *,
    ticket_id: str = "ticket-101",
    phase: str = "claimed",
    repo_ref: str = REPO,
    actor: str = "agent:antigravity",
    session: str = "sess-raw-secret-01",
    worktree_id: str = "ticket-101--demo",
    lease_rev: int = 1,
    heartbeat_at: str = "2026-12-29T14:54:00Z",
    extra: dict[str, object] | None = None,
) -> dict[str, object]:
    record: dict[str, object] = {
        "schema": "wellmanifest.change-lease/v1",
        "repositoryRef": repo_ref,
        "ticketId": ticket_id,
        "worktreeId": worktree_id,
        "ownerActor": actor,
        "ownerSession": session,
        "phase": phase,
        "leaseRevision": lease_rev,
        "fencingToken": lease_rev,
        "issuedAt": WS,
        "heartbeatAt": heartbeat_at,
    }
    if extra:
        record.update(extra)
    return record


class LocalSessionMetadataTests(unittest.TestCase):
    def _call(self, root: Path, **overrides):
        kwargs = {
            "repo_root": root,
            "repo": REPO,
            "scope_ref": "scope://org/demo",
            "producer_id": "prod-local-01",
            "consent_ref": "consent://operator/session-meta/v1",
            "window_start": WS,
            "window_end": WE,
            "as_of": WE,
        }
        kwargs.update(overrides)
        return collect_local_session_metadata(**kwargs)

    def test_collects_active_skips_released_pseudonymizes_and_holds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(leases_dir, "ticket-101--demo.json", _make_lease(ticket_id="ticket-101"))
            _write_lease(
                leases_dir,
                "ticket-102--done.json",
                _make_lease(ticket_id="ticket-102", phase="released", worktree_id="ticket-102--done"),
            )
            (leases_dir / "ticket-101--demo.json.lock").write_text("", encoding="utf-8")

            res = self._call(root)
            serialized = json.dumps(res)
            self.assertEqual(res["schema"], LOCAL_SESSION_METADATA_SCHEMA)
            self.assertTrue(res["valid"])
            self.assertEqual(res["status"], "COLLECTED")
            self.assertEqual(res["cadence_seconds"], DEFAULT_CADENCE_SECONDS)
            self.assertEqual(res["lookback_seconds"], DEFAULT_LOOKBACK_SECONDS)
            self.assertEqual(res["leases_scanned"], 2)
            self.assertEqual(res["leases_skipped"], 1)
            self.assertEqual(len(res["snapshots"]), 1)

            snap = res["snapshots"][0]
            self.assertEqual(snap["ticket_ref"], "ticket-101")
            self.assertEqual(snap["state"], "ACTIVE")
            self.assertEqual(snap["sequence"], 1)
            self.assertTrue(snap["actor_ref"].startswith("actor:"))
            self.assertTrue(snap["session_ref"].startswith("sess:"))
            self.assertTrue(snap["worktree_ref"].startswith("wt:"))
            self.assertFalse(snap["terminal_release_verified"])
            self.assertNotIn("sess-raw-secret-01", serialized)
            self.assertNotIn("agent:antigravity", serialized)
            self.assertNotIn(tmp, serialized)
            self.assertEqual(res["authority"], "advisory_only")
            self.assertIs(res["grants_execution_authority"], False)
            self.assertIs(res["auto_takeover"], False)
            self.assertIs(res["auto_lease_release"], False)
            self.assertIs(res["auto_import"], False)
            self.assertIs(res["acceptance_granted"], False)
            self.assertEqual(res["production_gate"], "HOLD")

    def test_end_to_end_round_trip_with_evaluate_session_continuity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(leases_dir, "ticket-101--demo.json", _make_lease(ticket_id="ticket-101"))

            collected = self._call(root)
            self.assertTrue(collected["valid"])
            evaluated = evaluate_session_continuity(
                window_start=WS,
                window_end=WE,
                as_of=WE,
                scope_repos=[REPO],
                snapshots=collected["snapshots"],
                incoming_proposals=[
                    {"proposal_id": "p-same", "repo": REPO, "ticket_ref": "ticket-101", "plan_changed": False},
                    {"proposal_id": "p-chg", "repo": REPO, "ticket_ref": "ticket-101", "plan_changed": True},
                    {"proposal_id": "p-new", "repo": REPO, "ticket_ref": "ticket-999", "plan_changed": False},
                ],
            )
            by_id = {item["proposal_id"]: item["recommendation"] for item in evaluated["recommendations"]}
            self.assertEqual(by_id["p-same"], "CONTINUE_EXISTING")
            self.assertEqual(by_id["p-chg"], "DEFER_CONFLICT")
            self.assertEqual(by_id["p-new"], "NEW_CANDIDATE")
            self.assertEqual(evaluated["production_gate"], "HOLD")

    def test_released_lease_requires_explicit_verified_terminal_ticket(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-102--done.json",
                _make_lease(ticket_id="ticket-102", phase="released", worktree_id="ticket-102--done"),
            )

            unverified = self._call(root, include_released=True)
            self.assertFalse(unverified["snapshots"][0]["terminal_release_verified"])
            eval_unv = evaluate_session_continuity(
                window_start=WS,
                window_end=WE,
                as_of=WE,
                scope_repos=[REPO],
                snapshots=unverified["snapshots"],
                incoming_proposals=[{"proposal_id": "p1", "repo": REPO, "ticket_ref": "ticket-102"}],
            )
            self.assertEqual(eval_unv["recommendations"][0]["recommendation"], "REVIEW_UNKNOWN")

            verified = self._call(
                root,
                include_released=True,
                verified_terminal_tickets=["ticket-102"],
            )
            self.assertTrue(verified["snapshots"][0]["terminal_release_verified"])
            eval_ver = evaluate_session_continuity(
                window_start=WS,
                window_end=WE,
                as_of=WE,
                scope_repos=[REPO],
                snapshots=verified["snapshots"],
                incoming_proposals=[{"proposal_id": "p1", "repo": REPO, "ticket_ref": "ticket-102"}],
            )
            self.assertEqual(eval_ver["recommendations"][0]["recommendation"], "NEW_CANDIDATE")

    def test_missing_consent_ref_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = self._call(Path(tmp), consent_ref="   ")
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "HOLD")
            self.assertIn("missing_consent_ref", res["findings"])

    def test_missing_leases_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = self._call(Path(tmp))
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "HOLD")
            self.assertIn("leases_directory_missing", res["findings"])

    def test_symlinked_lease_file_and_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target_file = base / "outside.json"
            target_file.write_text(json.dumps(_make_lease()), encoding="utf-8")

            root_file = base / "repo-file"
            leases_dir = root_file / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            (leases_dir / "linked.json").symlink_to(target_file)
            res_file = self._call(root_file)
            self.assertFalse(res_file["valid"])
            self.assertIn("symlink_forbidden", res_file["findings"])

            real_dir = base / "real-leases"
            real_dir.mkdir()
            root_dir = base / "repo-dir"
            (root_dir / ".subactor").mkdir(parents=True)
            (root_dir / ".subactor" / "leases").symlink_to(real_dir)
            res_dir = self._call(root_dir)
            self.assertFalse(res_dir["valid"])
            self.assertIn("symlink_forbidden", res_dir["findings"])

    def test_rejects_raw_keys_secrets_host_paths_and_pan(self) -> None:
        fake_tok = "gh" + "p_" + ("A1b2" * 6)
        fake_host = "/h" + "ome/alice/project/file.md"
        fake_pan = "4111" + (" 1111" * 3)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-103--bad.json",
                _make_lease(
                    ticket_id="ticket-103",
                    extra={
                        "raw_messages": ["do not store"],
                        "note": f"{fake_tok} {fake_host} {fake_pan}",
                    },
                ),
            )
            res = self._call(root)
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "HOLD")
            self.assertIn("raw_session_data_forbidden", res["findings"])
            self.assertIn("secret_pattern_detected", res["findings"])
            self.assertIn("host_path_leak", res["findings"])
            self.assertIn("payment_card_pan_forbidden", res["findings"])

    def test_repo_mismatch_and_malformed_json_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-104--other.json",
                _make_lease(ticket_id="ticket-104", repo_ref="other/repo"),
            )
            (leases_dir / "ticket-105--broken.json").write_text("{not-json", encoding="utf-8")
            res = self._call(root)
            self.assertFalse(res["valid"])
            self.assertIn("repo_mismatch_in_lease", res["findings"])
            self.assertIn("invalid_lease_record", res["findings"])

    def test_non_luhn_hyphenated_owner_session_id_does_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-106--ts-a.json",
                _make_lease(
                    ticket_id="ticket-106",
                    worktree_id="ticket-106--ts-a",
                    session="2026-1229-1506-57",
                ),
            )
            _write_lease(
                leases_dir,
                "ticket-107--ts-b.json",
                _make_lease(
                    ticket_id="ticket-107",
                    worktree_id="ticket-107--ts-b",
                    session="allocation-2026-12-29T15:06:56Z-313151-3c72cdde",
                ),
            )
            res = self._call(root)
            self.assertTrue(res["valid"])
            self.assertEqual(res["status"], "COLLECTED")
            self.assertEqual(res["findings"], [])
            self.assertEqual(len(res["snapshots"]), 2)
            self.assertEqual(res["production_gate"], "HOLD")

    def test_luhn_valid_allocation_owner_session_id_does_not_false_positive(self) -> None:
        fake_pan = "4111" + ("-1111" * 3)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-108--alloc.json",
                _make_lease(
                    ticket_id="ticket-108",
                    worktree_id="ticket-108--alloc",
                    session="allocation-2026-12-29T11:01:10Z-1358816-09996682",
                ),
            )
            ok_res = self._call(root)
            self.assertTrue(ok_res["valid"])
            self.assertEqual(ok_res["status"], "COLLECTED")
            self.assertEqual(ok_res["findings"], [])
            self.assertEqual(len(ok_res["snapshots"]), 1)

            _write_lease(
                leases_dir,
                "ticket-109--real-pan.json",
                _make_lease(
                    ticket_id="ticket-109",
                    worktree_id="ticket-109--real-pan",
                    session=fake_pan,
                ),
            )
            bad_res = self._call(root)
            self.assertFalse(bad_res["valid"])
            self.assertIn("payment_card_pan_forbidden", bad_res["findings"])

    def test_legacy_worktrees_v5_layout_record_supported_without_leaking_host_paths(self) -> None:
        fake_home = "/h" + "ome/alice"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-008--active.json",
                {
                    "schema": "wellmanifest.worktrees/v5",
                    "kind": "layout-record",
                    "repository": REPO,
                    "repositoryName": "scope",
                    "ticket": "ticket-008",
                    "slug": "active",
                    "branch": "ticket/008-active",
                    "pathStyle": "posix",
                    "primaryCheckout": f"{fake_home}/github/scope",
                    "worktreesRoot": f"{fake_home}/github/scope/.worktrees",
                    "worktreePath": f"{fake_home}/github/scope/.worktrees/ticket-008--active",
                    "leaseRoot": f"{fake_home}/github/scope/.subactor/leases",
                    "leasePath": f"{fake_home}/github/scope/.subactor/leases/ticket-008--active.json",
                    "owner": "codex-active",
                    "createdAt": "2026-12-29T14:52:00.123456+00:00",
                    "revision": 1,
                    "fencingToken": 1,
                    "state": "active",
                },
            )
            _write_lease(
                leases_dir,
                "ticket-009--done.json",
                {
                    "schema": "wellmanifest.worktrees/v5",
                    "kind": "layout-record",
                    "repository": REPO,
                    "repositoryName": "scope",
                    "ticket": "ticket-009",
                    "slug": "done",
                    "branch": "ticket/009-done",
                    "pathStyle": "posix",
                    "primaryCheckout": f"{fake_home}/github/scope",
                    "worktreesRoot": f"{fake_home}/github/scope/.worktrees",
                    "worktreePath": f"{fake_home}/github/scope/.worktrees/ticket-009--done",
                    "leaseRoot": f"{fake_home}/github/scope/.subactor/leases",
                    "leasePath": f"{fake_home}/github/scope/.subactor/leases/ticket-009--done.json",
                    "owner": "codex-done",
                    "createdAt": "2026-12-29T14:50:00+00:00",
                    "releasedAt": "2026-12-29T14:54:00+00:00",
                    "revision": 2,
                    "fencingToken": 2,
                    "state": "released",
                },
            )

            default_res = self._call(root)
            serialized = json.dumps(default_res)
            self.assertTrue(default_res["valid"])
            self.assertEqual(default_res["status"], "COLLECTED")
            self.assertEqual(default_res["findings"], [])
            self.assertEqual(default_res["leases_scanned"], 2)
            self.assertEqual(default_res["leases_skipped"], 1)
            self.assertNotIn(fake_home, serialized)
            self.assertEqual(len(default_res["snapshots"]), 1)
            snap = default_res["snapshots"][0]
            self.assertEqual(snap["ticket_ref"], "ticket-008")
            self.assertEqual(snap["state"], "ACTIVE")
            self.assertTrue(snap["observed_at"].endswith("Z"))
            self.assertTrue(snap["worktree_ref"].startswith("wt:"))

            evaluated = evaluate_session_continuity(
                window_start=WS,
                window_end=WE,
                as_of=WE,
                scope_repos=[REPO],
                snapshots=default_res["snapshots"],
                incoming_proposals=[{"proposal_id": "p-v5", "repo": REPO, "ticket_ref": "ticket-008", "plan_changed": False}],
            )
            self.assertEqual(evaluated["recommendations"][0]["recommendation"], "CONTINUE_EXISTING")

            incl_res = self._call(root, include_released=True, verified_terminal_tickets=["ticket-009"])
            self.assertTrue(incl_res["valid"])
            self.assertEqual(len(incl_res["snapshots"]), 2)
            done_snap = next(s for s in incl_res["snapshots"] if s["ticket_ref"] == "ticket-009")
            self.assertTrue(done_snap["terminal_release_verified"])
            self.assertEqual(done_snap["observed_at"], "2026-12-29T14:54:00Z")

    def test_legacy_worktrees_v5_rejects_raw_keys_secrets_pan_and_repo_mismatch(self) -> None:
        fake_tok = "gh" + "p_" + ("A1b2" * 6)
        fake_pan = "4111" + (" 1111" * 3)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-010--bad.json",
                {
                    "schema": "wellmanifest.worktrees/v5",
                    "kind": "layout-record",
                    "repository": "other/repo",
                    "ticket": "ticket-010",
                    "slug": "bad",
                    "owner": f"bad {fake_tok} {fake_pan}",
                    "raw_messages": ["forbidden"],
                    "createdAt": "2026-12-29T14:52:00+00:00",
                    "revision": 1,
                    "state": "active",
                },
            )
            res = self._call(root)
            self.assertFalse(res["valid"])
            self.assertIn("raw_session_data_forbidden", res["findings"])
            self.assertIn("secret_pattern_detected", res["findings"])
            self.assertIn("payment_card_pan_forbidden", res["findings"])
            self.assertIn("repo_mismatch_in_lease", res["findings"])

    def test_render_local_session_metadata_markdown_deterministic_and_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            _write_lease(
                leases_dir,
                "ticket-202--md.json",
                _make_lease(ticket_id="ticket-202", worktree_id="ticket-202--md"),
            )
            report = self._call(root)
            report["producer_id"] = "prod|line1\nline2"
            report["findings"] = ["note|a\nb"]

            rendered_a = render_local_session_metadata_markdown(report)
            rendered_b = render_local_session_metadata_markdown(report)
            self.assertEqual(rendered_a, rendered_b)
            self.assertIn("# Local Session Metadata Collection", rendered_a)
            self.assertIn(report["collection_digest"], rendered_a)
            self.assertIn("`ticket-202`", rendered_a)
            self.assertIn("`ACTIVE`", rendered_a)
            self.assertIn("`production_gate`: `HOLD`", rendered_a)
            self.assertIn(r"prod\|line1 line2", rendered_a)
            self.assertIn(r"`note\|a b`", rendered_a)

    def test_render_local_session_metadata_markdown_empty_hold_report(self) -> None:
        report = {
            "schema": LOCAL_SESSION_METADATA_SCHEMA,
            "valid": False,
            "status": "HOLD",
            "repo": REPO,
            "scope_ref": "scope://org/demo",
            "producer_id": "prod-empty",
            "consent_ref": "consent://operator/session-meta/v1",
            "window_start": WS,
            "window_end": WE,
            "as_of": WE,
            "cadence_seconds": DEFAULT_CADENCE_SECONDS,
            "lookback_seconds": DEFAULT_LOOKBACK_SECONDS,
            "leases_scanned": 0,
            "leases_skipped": 0,
            "snapshots": [],
            "findings": ["leases_directory_missing"],
            "collection_digest": "sha256:" + ("0" * 64),
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "auto_takeover": False,
            "auto_lease_release": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        rendered = render_local_session_metadata_markdown(report)
        self.assertIn("## Snapshots\n\n_none_\n", rendered)
        self.assertIn("- `leases_directory_missing`", rendered)
        self.assertIn("`status`: `HOLD`", rendered)

    def test_render_local_session_metadata_markdown_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_local_session_metadata_schema"):
            render_local_session_metadata_markdown({"schema": "other/v1"})

        fake_tok = "gh" + "p_" + ("A1b2" * 6)
        with self.assertRaisesRegex(ValueError, "secret_pattern_detected"):
            render_local_session_metadata_markdown(
                {
                    "schema": LOCAL_SESSION_METADATA_SCHEMA,
                    "producer_id": fake_tok,
                    "snapshots": [],
                    "findings": [],
                }
            )

        fake_home = "/h" + "ome/alice/"
        with self.assertRaisesRegex(ValueError, "host_path_leak"):
            render_local_session_metadata_markdown(
                {
                    "schema": LOCAL_SESSION_METADATA_SCHEMA,
                    "consent_ref": f"{fake_home}notes",
                    "snapshots": [],
                    "findings": [],
                }
            )


if __name__ == "__main__":
    unittest.main()
