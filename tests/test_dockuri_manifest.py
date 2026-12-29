"""Tests for operations/dockuri.json read-only catalog manifest."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from hashlib import sha256

from reference import assert_secret_free

MANIFEST_PATH = ROOT / "operations" / "dockuri.json"


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _load_module_from_path(rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(f"scope_manifest_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ScopeDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        assert_secret_free(manifest)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-scope")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 27)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-scope/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIn(op["outputSchema"]["type"], {"object", "string"})

        by_id = {op["id"]: op for op in ops}
        self.assertIn(
            "owner",
            by_id["export_return_receipt"]["inputSchema"]["properties"]["audience"]["enum"],
        )
        for op_id, aud_key in (
            ("build_source_diff", "audience"),
            ("verify_source_diff", "expected_audience"),
        ):
            op = by_id[op_id]
            self.assertIn("gap-reg-source-diff-006", op["tags"])
            self.assertIn(
                "owner",
                op["inputSchema"]["properties"][aud_key]["enum"],
            )
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))

        continuity = by_id["evaluate_session_continuity"]
        self.assertEqual(
            continuity["uri"], "proc://wellmanifest-scope/evaluate-session-continuity/v1"
        )
        self.assertEqual(
            continuity["runtimeRef"],
            "standard/session_continuity.py:evaluate_session_continuity",
        )
        self.assertEqual(continuity["effects"], ["pure"])
        self.assertIn("session-continuity", continuity["tags"])
        self.assertIn("atlas-r657", continuity["tags"])
        out_props = continuity["outputSchema"]["properties"]
        self.assertEqual(
            out_props["schema"], {"const": "wellmanifest.scope/session-continuity-readback/v1"}
        )
        self.assertEqual(out_props["authority"], {"const": "advisory_only"})
        self.assertEqual(out_props["grants_execution_authority"], {"const": False})
        self.assertEqual(out_props["auto_takeover"], {"const": False})
        self.assertEqual(out_props["auto_lease_release"], {"const": False})
        self.assertEqual(out_props["auto_import"], {"const": False})
        self.assertEqual(out_props["acceptance_granted"], {"const": False})
        self.assertEqual(out_props["production_gate"], {"const": "HOLD"})

        collector = by_id["collect_local_session_metadata"]
        self.assertEqual(
            collector["uri"], "proc://wellmanifest-scope/collect-local-session-metadata/v1"
        )
        self.assertEqual(
            collector["runtimeRef"],
            "standard/local_session_metadata.py:collect_local_session_metadata",
        )
        self.assertEqual(collector["effects"], ["read"])
        self.assertIn("local-metadata", collector["tags"])
        self.assertIn("atlas-r658", collector["tags"])
        col_props = collector["outputSchema"]["properties"]
        self.assertEqual(
            col_props["schema"],
            {"const": "wellmanifest.scope/local-session-metadata-collection/v1"},
        )
        self.assertEqual(col_props["authority"], {"const": "advisory_only"})
        self.assertEqual(col_props["grants_execution_authority"], {"const": False})
        self.assertEqual(col_props["auto_takeover"], {"const": False})
        self.assertEqual(col_props["auto_lease_release"], {"const": False})
        self.assertEqual(col_props["auto_import"], {"const": False})
        self.assertEqual(col_props["acceptance_granted"], {"const": False})
        self.assertEqual(col_props["production_gate"], {"const": "HOLD"})

        md_op = by_id["render_session_continuity_markdown"]
        self.assertEqual(
            md_op["uri"], "proc://wellmanifest-scope/render-session-continuity-markdown/v1"
        )
        self.assertEqual(
            md_op["runtimeRef"],
            "standard/session_continuity.py:render_session_continuity_markdown",
        )
        self.assertEqual(md_op["effects"], ["pure"])
        self.assertIn("session-continuity", md_op["tags"])
        self.assertIn("markdown", md_op["tags"])
        self.assertIn("atlas-r659", md_op["tags"])
        self.assertEqual(md_op["inputSchema"]["required"], ["report"])
        self.assertIs(md_op["inputSchema"]["additionalProperties"], False)
        self.assertEqual(md_op["outputSchema"], {"type": "string"})

        col_md_op = by_id["render_local_session_metadata_markdown"]
        self.assertEqual(
            col_md_op["uri"],
            "proc://wellmanifest-scope/render-local-session-metadata-markdown/v1",
        )
        self.assertEqual(
            col_md_op["runtimeRef"],
            "standard/local_session_metadata.py:render_local_session_metadata_markdown",
        )
        self.assertEqual(col_md_op["effects"], ["pure"])
        self.assertIn("local-metadata", col_md_op["tags"])
        self.assertIn("markdown", col_md_op["tags"])
        self.assertIn("atlas-r660", col_md_op["tags"])
        self.assertEqual(col_md_op["inputSchema"]["required"], ["report"])
        self.assertIs(col_md_op["inputSchema"]["additionalProperties"], False)
        self.assertEqual(col_md_op["outputSchema"], {"type": "string"})

        acc_md_op = by_id["render_independent_criterion_acceptance_markdown"]
        self.assertEqual(
            acc_md_op["uri"],
            "proc://wellmanifest-scope/render-independent-criterion-acceptance-markdown/v1",
        )
        self.assertEqual(
            acc_md_op["runtimeRef"],
            "standard/independent_acceptance_qualifier.py:render_independent_criterion_acceptance_markdown",
        )
        self.assertEqual(acc_md_op["effects"], ["pure"])
        self.assertIn("independent-acceptance", acc_md_op["tags"])
        self.assertIn("markdown", acc_md_op["tags"])
        self.assertIn("atlas-r661", acc_md_op["tags"])
        self.assertEqual(acc_md_op["inputSchema"]["required"], ["report"])
        self.assertIs(acc_md_op["inputSchema"]["additionalProperties"], False)
        self.assertEqual(acc_md_op["outputSchema"], {"type": "string"})

        qual = by_id["qualify_independent_criterion_acceptance"]
        self.assertEqual(
            qual["uri"],
            "proc://wellmanifest-scope/qualify-independent-criterion-acceptance/v1",
        )
        self.assertEqual(
            qual["runtimeRef"],
            "standard/independent_acceptance_qualifier.py:qualify_independent_criterion_acceptance",
        )
        self.assertEqual(qual["effects"], ["pure"])
        self.assertIn("independent-acceptance", qual["tags"])
        self.assertIn("atlas-r660", qual["tags"])
        q_props = qual["outputSchema"]["properties"]
        self.assertEqual(
            q_props["schema"],
            {
                "const": (
                    "wellmanifest.scope/independent-criterion-acceptance-qualification/v1"
                )
            },
        )
        self.assertEqual(q_props["authority"], {"const": "advisory_only"})
        self.assertEqual(q_props["grants_execution_authority"], {"const": False})
        self.assertEqual(q_props["fabricates_acceptance"], {"const": False})
        self.assertEqual(q_props["code_review_grants_acceptance"], {"const": False})
        self.assertEqual(q_props["self_merge_grants_acceptance"], {"const": False})
        self.assertEqual(q_props["auto_import"], {"const": False})
        self.assertEqual(q_props["acceptance_granted"], {"const": False})
        self.assertEqual(q_props["production_gate"], {"const": "HOLD"})

        audit_op = by_id["audit_source_pin_records"]
        self.assertEqual(
            audit_op["uri"], "proc://wellmanifest-scope/audit-source-pins/v1"
        )
        self.assertEqual(
            audit_op["runtimeRef"],
            "standard/source_pin_audit.py:audit_source_pin_records",
        )
        self.assertEqual(audit_op["effects"], ["pure"])
        self.assertIn("source-pin-audit", audit_op["tags"])
        self.assertIn("atlas-r660", audit_op["tags"])
        a_props = audit_op["outputSchema"]["properties"]
        self.assertEqual(
            a_props["schema"], {"const": "wellmanifest.scope/source-pin-audit/v1"}
        )
        self.assertEqual(a_props["authority"], {"const": "advisory_only"})
        self.assertEqual(a_props["grants_execution_authority"], {"const": False})
        self.assertEqual(a_props["promotes_accepted"], {"const": False})
        self.assertEqual(a_props["auto_import"], {"const": False})
        self.assertEqual(a_props["acceptance_granted"], {"const": False})
        self.assertEqual(a_props["production_gate"], {"const": "HOLD"})

        split_op = by_id["qualify_bounded_domain_catalog_split"]
        self.assertEqual(
            split_op["uri"],
            "proc://wellmanifest-scope/qualify-bounded-domain-catalog-split/v1",
        )
        self.assertEqual(
            split_op["runtimeRef"],
            "standard/domain_catalog_split.py:qualify_bounded_domain_catalog_split",
        )
        self.assertEqual(split_op["effects"], ["pure"])
        self.assertIn("catalogue-scale", split_op["tags"])
        self.assertIn("domain-catalog-split", split_op["tags"])
        self.assertIn("atlas-r662", split_op["tags"])
        s_in = split_op["inputSchema"]
        self.assertIs(s_in["additionalProperties"], False)
        self.assertEqual(s_in["required"], ["manifests", "domain_groups"])
        self.assertEqual(s_in["properties"]["max_operations_per_group"]["maximum"], 64)
        self.assertEqual(s_in["properties"]["max_group_bytes"]["maximum"], 1048576)
        s_props = split_op["outputSchema"]["properties"]
        self.assertEqual(
            s_props["schema"],
            {"const": "wellmanifest.scope/domain-catalog-split-qualification/v1"},
        )
        self.assertEqual(s_props["authority"], {"const": "advisory_only"})
        self.assertEqual(s_props["grants_execution_authority"], {"const": False})
        self.assertEqual(s_props["cap_bypassed"], {"const": False})
        self.assertEqual(s_props["new_resolver_created"], {"const": False})
        self.assertEqual(s_props["auto_import"], {"const": False})
        self.assertEqual(s_props["acceptance_granted"], {"const": False})
        self.assertEqual(s_props["production_gate"], {"const": "HOLD"})

    def test_runtime_refs_resolve_to_callables(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("standard/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")

    def test_criterion_readback_envelope_is_json_invocable_and_never_verifies_caller_json(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(op for op in manifest["operations"] if op["id"] == "criterion_readback")
        self.assertEqual(entry["runtimeRef"], "standard/criterion_readback.py:readback_envelope")
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)

        # Invalid/empty JSON fails closed cleanly without TypeError.
        invalid = fn({}, "2026-12-29T11:00:00Z")
        self.assertEqual(invalid, {"state": "UNKNOWN", "reason": "INVALID_INPUT", "items": []})
        self.assertEqual(set(invalid.keys()), {"state", "reason", "items"})

        # Fully valid synthetic criterion JSON.
        text_hash = sha256(b"Synthetic criterion text").hexdigest()
        valid_criterion = {
            "scope": "scope://github.com/taskinity/python",
            "criterion_id": f"taskinity/python/example#primary:{text_hash[:16]}",
            "criterion_sha256": text_hash,
            "ticket": "PLF-123",
            "ticket_revision": "revision-7",
            "stage": "runtime",
            "policy_sha256": "a" * 64,
            "profile_sha256": "b" * 64,
            "artifact_sha256": "c" * 64,
            "target": "service://github.com/taskinity/python/pilot/web",
            "pull_request": 32,
            "head_sha": "1" * 40,
            "base_sha": "2" * 40,
            "merge_sha": "3" * 40,
            "merged_at": "2026-12-24T09:00:00Z",
            "producers": ["writer", "publisher"],
            "verifiers": ["validator", "inspector"],
            "max_age_seconds": 1800,
        }

        future = fn(valid_criterion, "2026-12-24T08:59:59Z")
        self.assertEqual(future, {"state": "UNKNOWN", "reason": "FUTURE_PUBLICATION", "items": []})

        # Even valid caller JSON NEVER yields VERIFIED or FAILED without trusted readers.
        no_reader = fn(valid_criterion, "2026-12-24T09:04:00Z")
        self.assertEqual(
            no_reader,
            {"state": "UNKNOWN", "reason": "UNTRUSTED_CALLER_JSON_NO_READER", "items": []},
        )

        # Secret literal inside caller JSON fails closed to INVALID_INPUT.
        with_secret = dict(valid_criterion, note="sk-" + ("z" * 24))
        secret_res = fn(with_secret, "2026-12-24T09:04:00Z")
        self.assertEqual(secret_res, {"state": "UNKNOWN", "reason": "INVALID_INPUT", "items": []})

    def test_evaluate_session_continuity_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(
            op for op in manifest["operations"] if op["id"] == "evaluate_session_continuity"
        )
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)

        ws = "2026-12-29T13:00:00Z"
        we = "2026-12-29T13:06:00Z"
        result = fn(
            window_start=ws,
            window_end=we,
            as_of=we,
            scope_repos=["wellmanifest/scope"],
            snapshots=[
                {
                    "event_id": "evt-smoke-001",
                    "producer_id": "prod-local-01",
                    "sequence": 1,
                    "session_ref": "sess-opaque-01",
                    "actor_ref": "actor-pseudo-01",
                    "scope_ref": "scope://org/demo",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-022",
                    "worktree_ref": "wt-opaque-022",
                    "state": "ACTIVE",
                    "observed_at": "2026-12-29T13:04:00Z",
                    "frame_start": ws,
                    "frame_end": we,
                    "source_digest": "a" * 64,
                    "consent_ref": "consent://operator/session-meta/v1",
                    "evidence_ref": "uribus:evt-smoke-001",
                    "terminal_release_verified": False,
                }
            ],
            incoming_proposals=[
                {
                    "proposal_id": "prop-smoke-001",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-022",
                    "plan_changed": False,
                }
            ],
        )

        self.assertTrue(result["valid"])
        self.assertEqual(set(result.keys()), set(entry["outputSchema"]["required"]))
        self.assertEqual(result["schema"], "wellmanifest.scope/session-continuity-readback/v1")
        self.assertEqual(result["authority"], "advisory_only")
        self.assertIs(result["grants_execution_authority"], False)
        self.assertIs(result["auto_takeover"], False)
        self.assertIs(result["auto_lease_release"], False)
        self.assertIs(result["auto_import"], False)
        self.assertIs(result["acceptance_granted"], False)
        self.assertEqual(result["production_gate"], "HOLD")
        self.assertEqual(result["recommendations"][0]["recommendation"], "CONTINUE_EXISTING")
        self.assertTrue(result["readback_digest"].startswith("sha256:"))

    def test_collect_local_session_metadata_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(
            op for op in manifest["operations"] if op["id"] == "collect_local_session_metadata"
        )
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)

        ws = "2026-12-29T14:50:00Z"
        we = "2026-12-29T14:56:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            (leases_dir / "ticket-201--smoke.json").write_text(
                json.dumps(
                    {
                        "schema": "wellmanifest.change-lease/v1",
                        "repositoryRef": "wellmanifest/scope",
                        "ticketId": "ticket-201",
                        "worktreeId": "ticket-201--smoke",
                        "ownerActor": "agent:antigravity",
                        "ownerSession": "smoke-sess-01",
                        "phase": "claimed",
                        "leaseRevision": 1,
                        "fencingToken": 1,
                        "issuedAt": ws,
                        "heartbeatAt": "2026-12-29T14:54:00Z",
                    }
                ),
                encoding="utf-8",
            )
            result = fn(
                repo_root=root,
                repo="wellmanifest/scope",
                scope_ref="scope://org/demo",
                producer_id="prod-smoke-01",
                consent_ref="consent://operator/session-meta/v1",
                window_start=ws,
                window_end=we,
                as_of=we,
            )
            self.assertTrue(result["valid"])
            self.assertEqual(result["status"], "COLLECTED")
            self.assertEqual(set(result.keys()), set(entry["outputSchema"]["required"]))
            self.assertNotIn(tmp, json.dumps(result))
            self.assertEqual(result["authority"], "advisory_only")
            self.assertIs(result["grants_execution_authority"], False)
            self.assertIs(result["auto_takeover"], False)
            self.assertIs(result["auto_lease_release"], False)
            self.assertIs(result["auto_import"], False)
            self.assertIs(result["acceptance_granted"], False)
            self.assertEqual(result["production_gate"], "HOLD")

    def test_render_session_continuity_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        eval_ref = by_id["evaluate_session_continuity"]["runtimeRef"].split(":", 1)
        md_ref = by_id["render_session_continuity_markdown"]["runtimeRef"].split(":", 1)
        evaluate_fn = getattr(_load_module_from_path(eval_ref[0]), eval_ref[1])
        render_fn = getattr(_load_module_from_path(md_ref[0]), md_ref[1])

        ws = "2026-12-29T13:00:00Z"
        we = "2026-12-29T13:06:00Z"
        report = evaluate_fn(
            window_start=ws,
            window_end=we,
            as_of=we,
            scope_repos=["wellmanifest/scope"],
            snapshots=[
                {
                    "event_id": "evt-md-smoke-001",
                    "producer_id": "prod-local-01",
                    "sequence": 1,
                    "session_ref": "sess-opaque-01",
                    "actor_ref": "actor-pseudo-01",
                    "scope_ref": "scope://org/demo",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-030",
                    "worktree_ref": "wt-opaque-030",
                    "state": "ACTIVE",
                    "observed_at": "2026-12-29T13:04:00Z",
                    "frame_start": ws,
                    "frame_end": we,
                    "source_digest": "a" * 64,
                    "consent_ref": "consent://operator/session-meta/v1",
                    "evidence_ref": "uribus:evt-md-smoke-001",
                    "terminal_release_verified": False,
                }
            ],
            incoming_proposals=[
                {
                    "proposal_id": "prop-md-smoke-001",
                    "repo": "wellmanifest/scope",
                    "ticket_ref": "ticket-030",
                    "plan_changed": False,
                }
            ],
        )

        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Session Continuity Readback", rendered)
        self.assertIn(report["readback_digest"], rendered)
        self.assertIn("CONTINUE_EXISTING", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_qualify_independent_criterion_acceptance_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(
            op
            for op in manifest["operations"]
            if op["id"] == "qualify_independent_criterion_acceptance"
        )
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)

        h1 = "a" * 64
        h2 = "b" * 64
        h3 = "c" * 64
        res = fn(
            [
                {
                    "criterion_id": "org/repo/item-1#primary:aaaaaaaaaaaaaaaa",
                    "version": 1,
                    "criterion_sha256": h1,
                    "file_sha256": h2,
                    "current_sha256": h2,
                    "scope": "scope://org/repo",
                    "fixtures": {
                        "fixture.json": {"expected": h3, "observed": h3, "match": True}
                    },
                    "fixtures_confirmed": True,
                    "original_review": {
                        "review_state": "APPROVED",
                        "review_head_match": True,
                        "distinct_accounts": True,
                        "full_criterion_id_in_review": False,
                        "full_text_digest_in_review": False,
                    },
                },
                {
                    "criterion_id": "org/repo/item-2#primary:bbbbbbbbbbbbbbbb",
                    "version": 1,
                    "criterion_sha256": h2,
                    "file_sha256": h1,
                    "current_sha256": h1,
                    "scope": "scope://org/repo",
                    "self_merged": True,
                },
                {
                    "criterion_id": "org/repo/item-3#primary:cccccccccccccccc",
                    "version": 1,
                    "criterion_sha256": h3,
                    "file_sha256": h2,
                    "current_sha256": h2,
                    "scope": "scope://org/repo",
                    "author_actor": "agent:author",
                    "independent_decision": {
                        "reviewer_actor": "human:verifier",
                        "decided_at": "2026-12-29T15:00:00Z",
                        "outcome": "ACCEPT_CANDIDATE",
                        "criterion_id": "org/repo/item-3#primary:cccccccccccccccc",
                        "version": 1,
                        "criterion_sha256": h3,
                        "evidence_sha256": h2,
                        "scope": "scope://org/repo",
                        "decision_ref": "decision://verifier/dec-001",
                    },
                },
            ]
        )

        self.assertEqual(set(res.keys()), set(entry["outputSchema"]["required"]))
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["counts"]["code_review_only"], 1)
        self.assertEqual(res["counts"]["unknown_unreviewed_or_self_merged"], 1)
        self.assertEqual(res["counts"]["qualified_independent_decision"], 1)
        self.assertEqual(res["counts"]["accepted_granted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["fabricates_acceptance"], False)
        self.assertIs(res["code_review_grants_acceptance"], False)
        self.assertIs(res["self_merge_grants_acceptance"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_render_local_session_metadata_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        col_ref = by_id["collect_local_session_metadata"]["runtimeRef"].split(":", 1)
        md_ref = by_id["render_local_session_metadata_markdown"]["runtimeRef"].split(":", 1)
        collect_fn = getattr(_load_module_from_path(col_ref[0]), col_ref[1])
        render_fn = getattr(_load_module_from_path(md_ref[0]), md_ref[1])

        ws = "2026-12-29T14:50:00Z"
        we = "2026-12-29T14:56:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases_dir = root / ".subactor" / "leases"
            leases_dir.mkdir(parents=True)
            (leases_dir / "ticket-203--smoke.json").write_text(
                json.dumps(
                    {
                        "schema": "wellmanifest.change-lease/v1",
                        "repositoryRef": "wellmanifest/scope",
                        "ticketId": "ticket-203",
                        "worktreeId": "ticket-203--smoke",
                        "ownerActor": "agent:antigravity",
                        "ownerSession": "smoke-sess-02",
                        "phase": "claimed",
                        "leaseRevision": 1,
                        "fencingToken": 1,
                        "issuedAt": ws,
                        "heartbeatAt": "2026-12-29T14:54:00Z",
                    }
                ),
                encoding="utf-8",
            )
            report = collect_fn(
                repo_root=root,
                repo="wellmanifest/scope",
                scope_ref="scope://org/demo",
                producer_id="prod-md-smoke",
                consent_ref="consent://operator/session-meta/v1",
                window_start=ws,
                window_end=we,
                as_of=we,
            )

        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Local Session Metadata Collection", rendered)
        self.assertIn(report["collection_digest"], rendered)
        self.assertIn("`ticket-203`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_independent_acceptance_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        qual_ref = by_id["qualify_independent_criterion_acceptance"]["runtimeRef"].split(":", 1)
        md_ref = by_id["render_independent_criterion_acceptance_markdown"]["runtimeRef"].split(":", 1)
        qualify_fn = getattr(_load_module_from_path(qual_ref[0]), qual_ref[1])
        render_fn = getattr(_load_module_from_path(md_ref[0]), md_ref[1])

        report = qualify_fn(
            [
                {
                    "criterion_id": "org/repo/ur-01#primary:aaaaaaaaaaaaaaaa",
                    "version": 1,
                    "criterion_sha256": "a" * 64,
                    "file_sha256": "b" * 64,
                    "current_sha256": "b" * 64,
                    "scope": "scope://org/repo",
                    "original_review": {
                        "review_state": "APPROVED",
                        "review_head_match": True,
                        "distinct_accounts": True,
                    },
                }
            ]
        )
        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Independent Criterion Acceptance Qualification", rendered)
        self.assertIn(report["report_digest"], rendered)
        self.assertIn("`CODE_REVIEW_ONLY`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_audit_source_pin_records_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(
            op
            for op in manifest["operations"]
            if op["id"] == "audit_source_pin_records"
        )
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)
        h1 = "a" * 64
        h2 = "b" * 64
        h3 = "c" * 64
        res = fn(
            [
                {
                    "criterion_id": "org/repo/item-1#primary:aaaaaaaaaaaaaaaa",
                    "version": 1,
                    "criterion_sha256": h1,
                    "ref": "org/repo/docs/evidence/PR-1.json",
                    "file_sha256": h2,
                    "current_sha256": h2,
                    "same_pr_as_file": True,
                    "fixtures": {
                        "fixture.json": {"expected": h3, "observed": h3, "match": True}
                    },
                    "fixtures_confirmed": True,
                }
            ]
        )
        self.assertEqual(set(res.keys()), set(entry["outputSchema"]["required"]))
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "AUDITED")
        self.assertEqual(res["counts"]["ok_at_merge"], 1)
        self.assertEqual(res["counts"]["accepted_granted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["promotes_accepted"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_qualify_bounded_domain_catalog_split_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        entry = next(
            op
            for op in manifest["operations"]
            if op["id"] == "qualify_bounded_domain_catalog_split"
        )
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        fn = getattr(_load_module_from_path(rel_path), symbol)

        # Positive bounded split on the real scope manifest (14 <= 64).
        positive = fn(
            [manifest],
            {"scope-catalog": manifest["operations"]},
        )
        self.assertEqual(set(positive.keys()), set(entry["outputSchema"]["required"]))
        self.assertTrue(positive["valid"])
        self.assertEqual(positive["status"], "QUALIFIED")
        self.assertEqual(positive["counts"]["source_operations"], 27)
        self.assertEqual(positive["counts"]["missing_uris"], 0)
        self.assertEqual(positive["counts"]["duplicate_uris"], 0)
        self.assertEqual(positive["authority"], "advisory_only")
        self.assertIs(positive["grants_execution_authority"], False)
        self.assertIs(positive["cap_bypassed"], False)
        self.assertIs(positive["new_resolver_created"], False)
        self.assertIs(positive["auto_import"], False)
        self.assertIs(positive["acceptance_granted"], False)
        self.assertEqual(positive["production_gate"], "HOLD")

        # Negative unsplit 65 > 64 probe fails closed.
        oversized_ops = [
            {
                "id": f"op_{i:03d}",
                "name": f"op_{i:03d}",
                "uri": f"proc://oversized-demo/op-{i:03d}/v1",
                "runtimeRef": f"standard/demo.py:op_{i:03d}",
                "effects": ["pure"],
                "inputSchema": {"type": "object"},
                "outputSchema": {"type": "object"},
            }
            for i in range(65)
        ]
        oversized_manifest = {
            "schema": "wellmanifest.dockuri/manifest/v1",
            "app": "oversized-demo",
            "grants_execution_authority": False,
            "operations": oversized_ops,
        }
        negative = fn([oversized_manifest], {"atlas-lifecycle-policy": oversized_ops})
        self.assertFalse(negative["valid"])
        self.assertEqual(negative["status"], "HOLD")
        self.assertIn("group_exceeds_operation_cap", negative["findings"])
        self.assertIs(negative["cap_bypassed"], False)
        self.assertEqual(negative["production_gate"], "HOLD")

    def test_render_source_pin_audit_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        audit_entry = by_id["audit_source_pin_records"]
        render_entry = by_id["render_source_pin_audit_markdown"]
        audit_path, audit_sym = audit_entry["runtimeRef"].split(":", 1)
        render_path, render_sym = render_entry["runtimeRef"].split(":", 1)
        audit_fn = getattr(_load_module_from_path(audit_path), audit_sym)
        render_fn = getattr(_load_module_from_path(render_path), render_sym)
        h1, h2 = "a" * 64, "b" * 64
        report = audit_fn(
            [
                {
                    "criterion_id": "org/repo/item-1#primary:aaaaaaaaaaaaaaaa",
                    "version": 1,
                    "criterion_sha256": h1,
                    "ref": "org/repo/docs/evidence/PR-1.json",
                    "file_sha256": h2,
                    "current_sha256": h2,
                    "same_pr_as_file": True,
                    "fixtures": {},
                    "fixtures_confirmed": True,
                }
            ]
        )
        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Source-Pin Audit", rendered)
        self.assertIn(report["report_digest"], rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_domain_catalog_split_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        split_entry = by_id["qualify_bounded_domain_catalog_split"]
        render_entry = by_id["render_domain_catalog_split_markdown"]
        split_path, split_sym = split_entry["runtimeRef"].split(":", 1)
        render_path, render_sym = render_entry["runtimeRef"].split(":", 1)
        split_fn = getattr(_load_module_from_path(split_path), split_sym)
        render_fn = getattr(_load_module_from_path(render_path), render_sym)
        report = split_fn([manifest], {"scope-catalog": manifest["operations"]})
        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Bounded Domain Catalog Split Qualification", rendered)
        self.assertIn(report["report_digest"], rendered)
        self.assertIn("`cap_bypassed`: `false`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_return_verification_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_return_verification_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        summary = {
            "status": "PASS",
            "scope": "scope://org/demo",
            "audience": "owner",
            "source_sha256": "a" * 64,
            "exported_sha256": "a" * 64,
            "redaction_applied": False,
            "findings": [],
        }
        report = {
            "schema": "wellmanifest.scope/return-verification/v1",
            "status": "PASS",
            "valid": True,
            "scope": "scope://org/demo",
            "audience": "owner",
            "source_sha256": "a" * 64,
            "exported_sha256": "a" * 64,
            "redaction_applied": False,
            "findings": (),
            "receipt_digest": mod.canonical_sha256(summary),
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Return Receipt Verification", rendered)
        self.assertIn(report["receipt_digest"], rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_source_diff_verification_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_source_diff_verification_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        summary = {
            "status": "PASS",
            "scope": "scope://org/demo",
            "audience": "owner",
            "source_sha256": "a" * 64,
            "exported_sha256": "a" * 64,
            "redaction_applied": False,
            "findings": [],
        }
        report = {
            "schema": "wellmanifest.scope/source-diff-verification/v1",
            "status": "PASS",
            "valid": True,
            "scope": "scope://org/demo",
            "audience": "owner",
            "source_sha256": "a" * 64,
            "exported_sha256": "a" * 64,
            "redaction_applied": False,
            "findings": (),
            "receipt_digest": mod.canonical_sha256(summary),
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Source Diff Verification", rendered)
        self.assertIn(report["receipt_digest"], rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_package_documents_report_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_package_documents_report_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        report = {
            "projects": 1,
            "files": 8,
            "excluded_files": 0,
            "relative_links": 1,
            "external_links_not_checked": 0,
            "missing_documents": [],
            "empty_documents": [],
            "repeated_content": [],
            "broken_links": [],
            "ok": True,
        }
        rendered = render_fn(report)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Package Documents Check", rendered)
        self.assertIn("- `status`: `PASS` | `ok`: `true`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(report))

        with self.assertRaises(ValueError):
            render_fn({"ok": True})

    def test_render_criterion_readback_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_criterion_readback_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        envelope = {
            "state": "UNKNOWN",
            "reason": "UNTRUSTED_CALLER_JSON_NO_READER",
            "items": [],
        }
        rendered = render_fn(envelope)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Criterion Readback", rendered)
        self.assertIn("- `state`: `UNKNOWN` | `reason`: `UNTRUSTED_CALLER_JSON_NO_READER`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(envelope))

        with self.assertRaises(ValueError):
            render_fn({"state": "INVALID", "reason": "X", "items": []})

    def test_render_return_receipt_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_return_receipt_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        receipt = {
            "schema": "wellmanifest.scope/return-receipt/v1",
            "export": {"scope": "scope://github.com/org/demo", "audience": "owner"},
            "provenance": {
                "source_sha256": "a" * 64,
                "exported_sha256": "a" * 64,
                "redaction_applied": False,
            },
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "production_gate": "HOLD",
        }
        rendered = render_fn(receipt)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Return Receipt", rendered)
        self.assertIn("- `audience`: `owner`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(receipt))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_source_diff_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_source_diff_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        diff_doc = {
            "schema": "wellmanifest.scope/source-diff/v1",
            "scope": "scope://github.com/org/demo",
            "audience": "owner",
            "status": "DIFF_READY",
            "changed": True,
            "available_versions": ["base", "local"],
            "missing_versions": ["incoming"],
            "incomplete_versions": [],
            "provenance": {
                "source_sha256": "a" * 64,
                "exported_sha256": "a" * 64,
                "redaction_applied": False,
            },
            "diffs": {"base_to_local": "--- base\n+++ local\n", "base_to_incoming": None, "local_to_incoming": None},
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "production_gate": "HOLD",
        }
        rendered = render_fn(diff_doc)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope 3-Version Source Diff", rendered)
        self.assertIn("`base_to_local` | `present` | 2", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(diff_doc))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_visibility_policy_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_visibility_policy_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        policy = {
            "schema": "wellmanifest.scope/visibility/v1",
            "scope": "scope://github.com/org/demo",
            "fields": {"title": ["client"], "internal": []},
        }
        rendered = render_fn(policy)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Visibility Policy", rendered)
        self.assertIn("| `internal` | _owner-only_ |", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(policy))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_scope_export_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_scope_export_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        doc = {
            "schema": "wellmanifest.scope/export/v1",
            "scope": "scope://github.com/org/demo",
            "audience": "client",
            "grant_id": "grant-smoke-001",
            "data": {"title": "Smoke"},
        }
        rendered = render_fn(doc)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Export Envelope", rendered)
        self.assertIn("| `title` | `string` |", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(doc))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_export_check_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_export_check_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        vis = {
            "schema": "wellmanifest.scope/visibility/v1",
            "scope": "scope://github.com/org/demo",
            "fields": {"title": ["client"], "internal": []},
        }
        exp = {
            "schema": "wellmanifest.scope/export/v1",
            "scope": "scope://github.com/org/demo",
            "audience": "client",
            "grant_id": "grant-smoke-002",
            "data": {"title": "OK"},
        }
        rendered = render_fn(exp, vis)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Export Visibility Check", rendered)
        self.assertIn("- `status`: `PASS`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(exp, vis))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"}, vis)

    def test_render_scope_binding_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_scope_binding_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        scope = "scope://github.com/org/demo"
        binding = {
            "schema": "wellmanifest.scope/binding/v1",
            "scope": scope,
            "custody": {"scope": scope},
            "runtime": {"scope": scope, "vm_id": "vm-smoke-01"},
            "delivery": {"scope": scope, "service_ref": "service://github.com/org/demo/api"},
        }
        rendered = render_fn(binding)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Binding Record", rendered)
        self.assertIn("`vm-smoke-01`", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(binding))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})

    def test_render_service_catalog_markdown_manifest_smoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        entry = by_id["render_service_catalog_markdown"]
        rel_path, symbol = entry["runtimeRef"].split(":", 1)
        mod = _load_module_from_path(rel_path)
        render_fn = getattr(mod, symbol)
        catalog = {
            "schema": "wellmanifest.scope/service-catalog/v1",
            "services": [{"reference": "service://github.com/org/demo/api"}],
        }
        rendered = render_fn(catalog)
        self.assertIsInstance(rendered, str)
        self.assertIn("# Scope Service Catalog", rendered)
        self.assertIn("demo/api", rendered)
        self.assertIn("`production_gate`: `HOLD`", rendered)
        self.assertEqual(rendered, render_fn(catalog))

        with self.assertRaises(ValueError):
            render_fn({"schema": "invalid"})


if __name__ == "__main__":
    unittest.main()
