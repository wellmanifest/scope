"""PE-01 reference tests. Protected identities, observations and check outcomes are synthetic."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "standard"))

from criterion_readback import Criterion, Publication, Release, Runtime, Result, readback  # noqa: E402

MERGE = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)
BUILD = MERGE + timedelta(minutes=1)
NOW = MERGE + timedelta(minutes=4)
EXPIRY = NOW + timedelta(minutes=10)
TEXT_HASH = sha256(b"Pilot service returns the expected release").hexdigest()
PROJECTS = ("taskinity/python", "oqlos/oqlos-com")


def policy(repo=PROJECTS[0], stage="runtime"):
    return Criterion(
        f"scope://github.com/{repo}", f"{repo}/example#primary:{TEXT_HASH[:16]}", TEXT_HASH,
        "PLF-123", "revision-7", stage, "a" * 64, "b" * 64, "c" * 64,
        f"service://github.com/{repo}/pilot/web", 32, "1" * 40, "2" * 40, "3" * 40, MERGE,
        ("writer", "publisher"), ("validator", "inspector"), timedelta(minutes=30),
    )


class ReadbackTests(unittest.TestCase):
    def setUp(self):
        self.prepare(policy())

    def prepare(self, c):
        self.c = c
        self.reader = Mock()
        identity = {"name": "tests", "app": "project-ci", "workflow": "tests.yml"}
        subject = {"repository": c.scope.split("github.com/")[1], "pullRequest": 32,
                   "headSha": c.head_sha, "baseSha": c.base_sha}
        self.evaluate = Mock(return_value=([{**identity, "status": "satisfied", "runId": 15}], []))
        run = {**identity, "id": 15, "conclusion": "success", "headSha": c.head_sha, "baseSha": c.base_sha}
        self.pub = Publication(c, "validator", "4" * 64, NOW, EXPIRY,
                               {"required": [identity], "sourceSha": c.base_sha, "repository": subject["repository"]},
                               {"runs": [run], "subject": subject, "complete": True})
        self.release = Release(c, "inspector", "5" * 64, NOW, EXPIRY + timedelta(minutes=5),
                               c.merge_sha, c.artifact_sha256, BUILD)
        self.live = Runtime(c, "inspector", "6" * 64, NOW, EXPIRY - timedelta(minutes=1),
                            {"schema": "wellmanifest.activation-journal/v1", "phase": "healthy", "ok": True,
                             "releaseDigest": c.artifact_sha256, "sourceSha": c.merge_sha,
                             "updatedAt": "2026-12-24T09:02:00Z", "previous": "/old", "release": "/new",
                             "version": "0.1.0", "channel": "developer"},
                            c.target, c.merge_sha, c.artifact_sha256, "success")
        self.reader.publication.return_value = self.pub
        self.reader.release.return_value = self.release
        self.reader.runtime.return_value = self.live

    def observe(self, **kw):
        return readback(kw.get("criterion", self.c), reader=self.reader, evaluate=self.evaluate, now=kw.get("now", NOW))

    def unknown(self, **kw):
        result = self.observe(**kw)
        self.assertEqual((result.state, result.evidence, result.expires_at), ("UNKNOWN", (), None))
        self.assertNotIn("sensitive", str(result))

    def test_exact_native_subject_and_minimum_stage_across_projects(self):
        for repo in PROJECTS:
            for index, stage in enumerate(("test", "artifact", "runtime")):
                with self.subTest(repo=repo, stage=stage):
                    self.prepare(policy(repo, stage))
                    result = self.observe()
                    evidence = tuple(d * 64 for d in "456"[:index + 1])
                    limit = self.live.expires_at if index == 2 else EXPIRY
                    self.assertEqual((result.state, result.evidence, result.expires_at), ("VERIFIED", evidence, limit))
                    self.reader.publication.assert_called_once_with(self.c)
                    self.assertEqual(self.reader.release.call_count, int(index > 0))
                    self.assertEqual(self.reader.runtime.call_count, int(index == 2))
                    self.evaluate.assert_called_once_with(
                        self.pub.inventory, self.pub.snapshot,
                        {"repository": repo, "pullRequest": 32, "headSha": "1" * 40, "baseSha": "2" * 40}, MERGE)
                    self.assertEqual(result, self.observe())

    def test_exact_scope_revision_stage_profile_and_release(self):
        other = policy(PROJECTS[1])
        for item, field in ((self.pub, "publication"), (self.release, "release"), (self.live, "runtime")):
            source = getattr(self.reader, field)
            for key, value in {
                "ticket": "PLF-456", "ticket_revision": "revision-8", "criterion_id": other.criterion_id,
                "criterion_sha256": TEXT_HASH[:16] + "1" * 48, "policy_sha256": "0" * 64,
                "profile_sha256": "0" * 64, "artifact_sha256": "d" * 64, "stage": "test",
                "target": self.c.target.replace("/pilot/", "/another/"), "head_sha": "0" * 40,
                "base_sha": "0" * 40, "merge_sha": "0" * 40, "pull_request": 33,
                "merged_at": MERGE - timedelta(seconds=1), "verifiers": ("inspector",),
            }.items():
                with self.subTest(source=field, change=key):
                    source.return_value = replace(item, criterion=replace(self.c, **{key: value}))
                    self.unknown()
            source.return_value = replace(item, criterion=other)
            self.unknown()
            source.return_value = item

    def test_malformed_policy_does_not_invoke_a_reader(self):
        for key, value in {
            "scope": self.c.scope + "/workspace", "criterion_id": "someone/else/task#other:0",
            "pull_request": True, "ticket_revision": "", "target": policy(PROJECTS[1]).target,
            "ticket": "123", "profile_sha256": "0" * 63, "merged_at": MERGE.replace(tzinfo=None),
            "verifiers": ("writer",), "producers": (), "stage": "status", "head_sha": self.c.base_sha,
        }.items():
            with self.subTest(key=key):
                self.unknown(criterion=replace(self.c, **{key: value}))
        self.unknown(now=MERGE - timedelta(seconds=1))
        self.unknown(now=NOW.replace(tzinfo=None))
        self.assertEqual(self.reader.mock_calls, [])

    def test_missing_stale_self_reported_or_unavailable(self):
        for entry, name in ((self.pub, "publication"), (self.release, "release"), (self.live, "runtime")):
            source = getattr(self.reader, name)
            for value in (None, {}, {"verified": True}, replace(entry, verifier="writer"),
                          replace(entry, verifier="publisher"), replace(entry, verifier="untrusted"),
                          replace(entry, expires_at=NOW), replace(entry, evidence_sha256=""),
                          replace(entry, observed_at=EXPIRY), replace(entry, observed_at=MERGE - timedelta(seconds=1))):
                with self.subTest(source=name):
                    source.return_value = value
                    self.unknown()
            source.side_effect = RuntimeError("sensitive")
            self.unknown()
            source.side_effect = None
            source.return_value = entry

    def test_checks_cannot_be_substituted_by_an_activation(self):
        for value in (([], []), ([{"status": "satisfied"}], ["wrong base"]),
                      ([{"status": "skipped"}], []), ([{"status": "pending"}], []), (None, None)):
            with self.subTest(result=value):
                self.evaluate.return_value = value
                self.unknown()
        self.evaluate.side_effect = RuntimeError("sensitive")
        self.unknown()
        self.reader.release.assert_not_called()
        self.reader.runtime.assert_not_called()

    def test_missing_or_unrelated_artifact(self):
        for change in (dict(source_sha=self.c.head_sha), dict(artifact_sha256="d" * 64),
                       dict(built_at=EXPIRY), dict(built_at=MERGE - timedelta(seconds=1))):
            self.reader.release.return_value = replace(self.release, **change)
            self.unknown()
        self.reader.runtime.assert_not_called()

    def test_healthy_journal_is_insufficient_without_bound_observation(self):
        for change in (dict(target=policy(PROJECTS[1]).target), dict(source_sha=self.c.head_sha),
                       dict(artifact_sha256="d" * 64), dict(observed_at=BUILD), dict(conclusion="skipped"),
                       dict(conclusion="unknown"), dict(conclusion=True)):
            self.reader.runtime.return_value = replace(self.live, **change)
            self.unknown()
        for change in (dict(phase="rolled-back"), dict(ok=1), dict(schema="other"),
                       dict(previous="/new"), dict(sourceSha=self.c.head_sha), dict(releaseDigest="d" * 64),
                       dict(updatedAt="2026-12-24T09:04:00.000001Z"), dict(updatedAt="2026-12-24T09:00:59Z"),
                       dict(updatedAt="2026-12-24T09:02:03")):
            self.reader.runtime.return_value = replace(self.live, journal={**self.live.journal, **change})
            self.unknown()
        self.reader.runtime.return_value = replace(self.live, conclusion="failure")
        self.assertEqual(self.observe(), Result("FAILED", "RUNTIME", tuple(d * 64 for d in "456"),
                                                self.live.expires_at))
        self.unknown(now=self.live.expires_at)
    def test_require_the_selected_run_and_all_three_check_identifiers(self):
        check = self.evaluate.return_value[0][0]
        for field in ("name", "app", "workflow", "runId"):
            for alternative in (None, "another", 16, True):
                self.evaluate.return_value = ([{**check, field: alternative}], [])
                self.unknown()
        self.evaluate.return_value = ([{"status": "satisfied", "runId": 15}], [])
        self.unknown()
        self.reader.release.assert_not_called()

    def test_do_not_reuse_one_receipt_or_refresh_the_observation_by_extending_expiry(self):
        self.reader.release.return_value = replace(self.release, evidence_sha256=self.pub.evidence_sha256)
        self.unknown()
        self.prepare(replace(self.c, max_age=timedelta(seconds=30)))
        self.assertEqual(self.observe().expires_at, NOW + timedelta(seconds=30))
        self.unknown(now=NOW + timedelta(seconds=30))
        self.prepare(replace(self.c, max_age=timedelta(0)))
        self.unknown()
        self.reader.publication.assert_not_called()

    def test_an_incomplete_journal_never_counts(self):
        for key in self.live.journal:
            data = self.live.journal.copy()
            del data[key]
            self.reader.runtime.return_value = replace(self.live, journal=data)
            self.unknown()

    def test_non_plf_native_planfile_ticket_keys(self):
        for ticket in ("STARTER-010", "NP-101", "PDSL-008"):
            with self.subTest(accepted=ticket):
                self.prepare(replace(policy(stage="test"), ticket=ticket))
                result = self.observe()
                self.assertEqual((result.state, result.evidence, result.expires_at),
                                 ("VERIFIED", (self.pub.evidence_sha256,), EXPIRY))
                self.reader.publication.return_value = replace(
                    self.pub, criterion=replace(self.c, ticket="PLF-123"))
                self.unknown()
        for bad in ("", "123", "plf-123", "PLF-", "PLF-abc", "PLF-123 extra",
                    "0ABC-1", "PLF-1-2", "A" * 17 + "-1", "PLF-" + "1" * 13):
            with self.subTest(rejected=bad):
                self.prepare(replace(policy(stage="test"), ticket=bad))
                self.unknown()
                self.assertEqual(self.reader.mock_calls, [])
