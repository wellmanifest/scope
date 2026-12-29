# SPDX-License-Identifier: Apache-2.0
"""Tests for read-only signed session continuity evaluator (Atlas r6.57)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from session_continuity import (
    DEFAULT_CADENCE_SECONDS,
    DEFAULT_LOOKBACK_SECONDS,
    SESSION_CONTINUITY_SCHEMA,
    evaluate_session_continuity,
)

SHA_1 = "a" * 64
SHA_2 = "b" * 64
WS = "2026-12-29T13:00:00Z"
WE = "2026-12-29T13:06:00Z"
AS_OF = "2026-12-29T13:06:00Z"


def _snap(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "event_id": "evt-001",
        "producer_id": "prod-local-01",
        "sequence": 1,
        "session_ref": "sess-opaque-01",
        "actor_ref": "actor-pseudo-01",
        "scope_ref": "scope://org/demo",
        "repo": "wellmanifest/scope",
        "ticket_ref": "ticket-021",
        "worktree_ref": "wt-opaque-021",
        "state": "ACTIVE",
        "observed_at": "2026-12-29T13:04:00Z",
        "frame_start": WS,
        "frame_end": WE,
        "source_digest": SHA_1,
        "consent_ref": "consent://operator/session-meta/v1",
        "evidence_ref": "uribus:evt-001",
        "terminal_release_verified": False,
    }
    base.update(overrides)
    return base


def _assert_hold(test: unittest.TestCase, result: dict[str, object]) -> None:
    test.assertEqual(result["schema"], SESSION_CONTINUITY_SCHEMA)
    test.assertEqual(result["authority"], "advisory_only")
    test.assertIs(result["grants_execution_authority"], False)
    test.assertIs(result["auto_takeover"], False)
    test.assertIs(result["auto_lease_release"], False)
    test.assertIs(result["auto_import"], False)
    test.assertIs(result["acceptance_granted"], False)
    test.assertEqual(result["production_gate"], "HOLD")


class SessionContinuityTests(unittest.TestCase):
    def test_valid_pt3m_pt6m_window_and_disjoint_parallel_ticket(self) -> None:
        self.assertEqual(DEFAULT_CADENCE_SECONDS, 180)
        self.assertEqual(DEFAULT_LOOKBACK_SECONDS, 360)

        snaps = [
            _snap(event_id="evt-1", sequence=1, ticket_ref="ticket-021", worktree_ref="wt-021"),
            _snap(event_id="evt-2", sequence=2, ticket_ref="ticket-022", worktree_ref="wt-022"),
        ]
        proposals = [
            {
                "proposal_id": "prop-continue",
                "repo": "wellmanifest/scope",
                "ticket_ref": "ticket-021",
                "plan_changed": False,
            },
            {
                "proposal_id": "prop-conflict",
                "repo": "wellmanifest/scope",
                "ticket_ref": "ticket-022",
                "plan_changed": True,
            },
            {
                "proposal_id": "prop-disjoint",
                "repo": "wellmanifest/scope",
                "ticket_ref": "ticket-099",
                "plan_changed": False,
            },
            {
                "proposal_id": "prop-uncovered",
                "repo": "wellmanifest/urg",
                "ticket_ref": "ticket-020",
                "plan_changed": False,
            },
        ]
        res1 = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope", "wellmanifest/urg"],
            snapshots=snaps,
            incoming_proposals=proposals,
        )
        res2 = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/urg", "wellmanifest/scope"],
            snapshots=snaps,
            incoming_proposals=proposals,
        )
        self.assertIs(res1["valid"], True)
        self.assertEqual(res1["readback_digest"], res2["readback_digest"])
        by_prop = {r["proposal_id"]: r["recommendation"] for r in res1["recommendations"]}
        self.assertEqual(by_prop["prop-continue"], "CONTINUE_EXISTING")
        self.assertEqual(by_prop["prop-conflict"], "DEFER_CONFLICT")
        self.assertEqual(by_prop["prop-disjoint"], "NEW_CANDIDATE")
        self.assertEqual(by_prop["prop-uncovered"], "REVIEW_UNKNOWN")
        _assert_hold(self, res1)

    def test_exact_dedup_and_digest_conflict(self) -> None:
        dedup = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[_snap(event_id="evt-dup"), _snap(event_id="evt-dup")],
        )
        self.assertIs(dedup["valid"], True)
        self.assertEqual(dedup["deduplicated_count"], 1)

        conflict = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[
                _snap(event_id="evt-dup", source_digest=SHA_1),
                _snap(event_id="evt-dup", source_digest=SHA_2),
            ],
        )
        self.assertIs(conflict["valid"], False)
        self.assertIn("duplicate_event_digest_conflict", conflict["findings"])
        self.assertEqual(len(conflict["conflicts"]), 1)
        _assert_hold(self, conflict)

    def test_stale_snapshot_marks_unknown_without_releasing_lease(self) -> None:
        res = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of="2026-12-29T13:20:00Z",
            scope_repos=["wellmanifest/scope"],
            snapshots=[_snap(observed_at="2026-12-29T13:00:00Z", state="ACTIVE")],
            incoming_proposals=[
                {
                    "proposal_id": "prop-stale",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-021",
                    "plan_changed": False,
                }
            ],
        )
        self.assertIn("stale_snapshot_unknown", res["findings"])
        self.assertEqual(res["accepted_snapshots"][0]["effective_state"], "UNKNOWN")
        self.assertEqual(res["recommendations"][0]["recommendation"], "REVIEW_UNKNOWN")
        _assert_hold(self, res)

    def test_finished_requires_independent_terminal_release(self) -> None:
        unreleased = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[_snap(state="FINISHED", terminal_release_verified=False)],
            incoming_proposals=[
                {
                    "proposal_id": "prop-fin-1",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-021",
                    "plan_changed": False,
                }
            ],
        )
        self.assertEqual(unreleased["recommendations"][0]["recommendation"], "REVIEW_UNKNOWN")

        released = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[_snap(state="FINISHED", terminal_release_verified=True)],
            incoming_proposals=[
                {
                    "proposal_id": "prop-fin-2",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-021",
                    "plan_changed": False,
                }
            ],
        )
        self.assertEqual(released["recommendations"][0]["recommendation"], "NEW_CANDIDATE")
        _assert_hold(self, released)

    def test_rejects_raw_session_data_host_path_secret_pan_and_missing_consent(self) -> None:
        fake_secret = "gh" + "p_" + "D" * 24
        fake_home = "/h" + "ome/" + "demo_user/.worktrees/wt-1"
        res = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[
                _snap(
                    worktree_ref=fake_home,
                    consent_ref="",
                    raw_messages=[fake_secret, "4111-1111-1111-1111"],
                )
            ],
        )
        self.assertIs(res["valid"], False)
        for expected in (
            "raw_session_data_forbidden",
            "host_path_leak",
            "secret_pattern_detected",
            "payment_card_pan_forbidden",
            "missing_consent_ref",
        ):
            self.assertIn(expected, res["findings"])
        _assert_hold(self, res)

    def test_sequence_monotonicity_scoped_per_producer_and_repo(self) -> None:
        res = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope", "wellmanifest/urg"],
            snapshots=[
                _snap(
                    event_id="evt-scope-1",
                    producer_id="agent:antigravity-readback",
                    repo="wellmanifest/scope",
                    sequence=1,
                    ticket_ref="ticket-021",
                    worktree_ref="wt-scope-021",
                ),
                _snap(
                    event_id="evt-urg-1",
                    producer_id="agent:antigravity-readback",
                    repo="wellmanifest/urg",
                    sequence=1,
                    ticket_ref="ticket-018",
                    worktree_ref="wt-urg-018",
                ),
            ],
        )
        self.assertIs(res["valid"], True)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["covered_repos"], ["wellmanifest/scope", "wellmanifest/urg"])
        _assert_hold(self, res)

    def test_non_monotonic_sequence_same_producer_and_repo_fails_closed(self) -> None:
        for second_seq, expected in ((2, "non_monotonic_sequence"), (1, "non_monotonic_sequence"), (0, "invalid_snapshot")):
            with self.subTest(second_seq=second_seq):
                res = evaluate_session_continuity(
                    window_start=WS,
                    window_end=WE,
                    as_of=AS_OF,
                    scope_repos=["wellmanifest/scope"],
                    snapshots=[
                        _snap(
                            event_id="evt-seq-a",
                            producer_id="agent:antigravity-readback",
                            repo="wellmanifest/scope",
                            sequence=2,
                            ticket_ref="ticket-021",
                            worktree_ref="wt-scope-021",
                        ),
                        _snap(
                            event_id="evt-seq-b",
                            producer_id="agent:antigravity-readback",
                            repo="wellmanifest/scope",
                            sequence=second_seq,
                            ticket_ref="ticket-022",
                            worktree_ref="wt-scope-022",
                        ),
                    ],
                )
                self.assertIn(expected, res["findings"])
                _assert_hold(self, res)

    def test_render_session_continuity_markdown_determinism_and_escaping(self) -> None:
        from session_continuity import render_session_continuity_markdown

        res = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[
                _snap(
                    event_id="evt-md-1",
                    producer_id="agent:antigravity-readback",
                    repo="wellmanifest/scope",
                    sequence=1,
                    ticket_ref="ticket-028",
                    worktree_ref="wt-scope-028",
                )
            ],
            incoming_proposals=[
                {
                    "proposal_id": "prop|pipe\nline",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-028",
                    "plan_changed": False,
                }
            ],
        )
        md1 = render_session_continuity_markdown(res)
        md2 = render_session_continuity_markdown(res)
        self.assertEqual(md1, md2)
        self.assertTrue(md1.endswith("\n") and not md1.endswith("\n\n"))
        self.assertIn("# Session Continuity Readback", md1)
        self.assertIn(res["readback_digest"], md1)
        self.assertIn("`auto_takeover`: `false`", md1)
        self.assertIn("`auto_lease_release`: `false`", md1)
        self.assertIn("`production_gate`: `HOLD`", md1)
        self.assertIn("## Recommendations", md1)
        self.assertIn(r"prop\|pipe line", md1)
        self.assertIn("`CONTINUE_EXISTING`", md1)

    def test_render_session_continuity_markdown_empty_frame_review_unknown(self) -> None:
        from session_continuity import render_session_continuity_markdown

        res = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[],
            incoming_proposals=[
                {
                    "proposal_id": "prop-empty-1",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-099",
                    "plan_changed": False,
                }
            ],
        )
        md = render_session_continuity_markdown(res)
        self.assertIn("`REVIEW_UNKNOWN`", md)
        self.assertIn("missing_snapshot_coverage", md)
        self.assertIn("`auto_lease_release`: `false`", md)
        self.assertIn("`production_gate`: `HOLD`", md)

    def test_render_session_continuity_markdown_rejects_bad_schema_and_secrets(self) -> None:
        from session_continuity import render_session_continuity_markdown

        with self.assertRaisesRegex(ValueError, "invalid_session_continuity_schema"):
            render_session_continuity_markdown({"schema": "unknown/v0"})

        valid = evaluate_session_continuity(
            window_start=WS,
            window_end=WE,
            as_of=AS_OF,
            scope_repos=["wellmanifest/scope"],
            snapshots=[],
            incoming_proposals=[],
        )
        fake_token = "gh" + "p_" + ("A" * 24)
        tampered = dict(valid)
        tampered["readback_digest"] = fake_token
        with self.assertRaises(ValueError):
            render_session_continuity_markdown(tampered)


if __name__ == "__main__":
    unittest.main()
