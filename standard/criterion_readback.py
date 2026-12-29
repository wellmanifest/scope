"""Reference composition of a TODO criterion after protected verification (PE-01).

Only a trusted caller can provide the policy, clock, readers and native evaluator.
The types describe in-process results, not a document format. No grant or closure.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Protocol

from reference import assert_secret_free, parse_scope, parse_service_ref


@dataclass(frozen=True)
class Criterion:
    """One criterion, one protected publication subject and one expected target."""

    scope: str
    criterion_id: str
    criterion_sha256: str
    ticket: str
    ticket_revision: str
    stage: str
    policy_sha256: str
    profile_sha256: str
    artifact_sha256: str
    target: str
    pull_request: int
    head_sha: str
    base_sha: str
    merge_sha: str
    merged_at: datetime
    producers: tuple[str, ...]
    verifiers: tuple[str, ...]
    max_age: timedelta


@dataclass(frozen=True)
class Observation:
    """Fresh audit of the original evidence by an independent, protected reader."""

    criterion: Criterion
    verifier: str
    evidence_sha256: str
    observed_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class Publication(Observation):
    """After authenticated attestation, publication and exact merge readback."""

    inventory: dict
    snapshot: dict


@dataclass(frozen=True)
class Release(Observation):
    """After independent build provenance verification."""

    source_sha: str
    artifact_sha256: str
    built_at: datetime


@dataclass(frozen=True)
class Runtime(Observation):
    """Deployment-validated journal plus a separate observation of the running service."""

    journal: dict
    target: str
    source_sha: str
    artifact_sha256: str
    conclusion: str


class Reader(Protocol):
    def publication(self, expected: Criterion) -> Publication | None: ...
    def release(self, expected: Criterion) -> Release | None: ...
    def runtime(self, expected: Criterion) -> Runtime | None: ...


@dataclass(frozen=True)
class Result:
    state: str
    reason: str
    evidence: tuple[str, ...] = ()
    expires_at: datetime | None = None


def _text(value):
    return type(value) is str and 0 < len(value) <= 1024 and value == value.strip() and value.isprintable()


def _hash(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value) is not None


def _utc(value):
    return type(value) is datetime and value.tzinfo is timezone.utc


def _subject(c):
    root, target = parse_scope(c.scope), parse_service_ref(c.target)
    repo = f"{root.org}/{root.project}"
    if not (root.is_project and root.uri == c.scope and root.domain == "github.com"
            and target.scope.project_scope == root and str(target) == c.target
            and all(_hash(x) for x in (c.criterion_sha256, c.policy_sha256, c.profile_sha256, c.artifact_sha256))
            and re.fullmatch(re.escape(repo) + r"/[a-z0-9][a-z0-9-]*#[a-z0-9-]+:" + c.criterion_sha256[:16],
                             c.criterion_id)
            and re.fullmatch(r"[A-Z][A-Z0-9]{0,15}-[0-9]{1,12}", c.ticket) and _text(c.ticket_revision)
            and c.stage in ("test", "artifact", "runtime")
            and type(c.pull_request) is int and c.pull_request > 0
            and all(re.fullmatch("[0-9a-f]{40}", x) for x in (c.head_sha, c.base_sha, c.merge_sha))
            and c.head_sha != c.base_sha and c.merge_sha != c.base_sha and _utc(c.merged_at)
            and type(c.max_age) is timedelta and c.max_age > timedelta(0)
            and type(c.producers) is tuple and type(c.verifiers) is tuple and c.producers and c.verifiers
            and all(_text(x) for x in c.producers + c.verifiers)
            and set(c.producers).isdisjoint(c.verifiers)):
        raise ValueError("unbound criterion")
    return {"repository": repo, "pullRequest": c.pull_request, "headSha": c.head_sha, "baseSha": c.base_sha}


def _current(result, kind, expected, now):
    return (type(result) is kind and type(result.criterion) is Criterion
            and _subject(result.criterion) == _subject(expected) and result.criterion == expected
            and result.verifier in expected.verifiers and _hash(result.evidence_sha256)
            and _utc(result.observed_at) and _utc(result.expires_at)
            and expected.merged_at <= result.observed_at <= now < result.expires_at
            and now - result.observed_at < expected.max_age)


def _bound_checks(publication, subject, evaluate):
    inventory, snapshot = publication.inventory, publication.snapshot
    checks, findings = evaluate(inventory, snapshot, subject, publication.criterion.merged_at)
    if (findings != [] or type(checks) is not list or not checks
            or len(checks) != len(inventory["required"]) or snapshot["complete"] is not True
            or snapshot["subject"] != subject or inventory["sourceSha"] != subject["baseSha"]
            or inventory["repository"] != subject["repository"]):
        return False

    # Tie the native evaluator's decisions to the original check identities and selected runs.
    # Run selection, chronology, reruns and pagination validation belong to check_runs.evaluate.
    by_id = {run["id"]: run for run in snapshot["runs"]}
    if len(by_id) != len(snapshot["runs"]):
        return False
    for required, check in zip(inventory["required"], checks):
        if check["status"] != "satisfied" or type(check["runId"]) is not int or check["runId"] <= 0:
            return False
        run = by_id[check["runId"]]
        if (run["conclusion"] != "success" or run["headSha"] != subject["headSha"]
                or run["baseSha"] != subject["baseSha"]
                or any(not _text(required[key]) or required[key] != check[key] or required[key] != run[key]
                       for key in ("name", "app", "workflow"))):
            return False
    return True


def _activated(journal, expected, built_at, observed_at):
    # The deployment reader has validated the full native schema and the rollback binding.
    if not (type(journal) is dict and journal["schema"] == "wellmanifest.activation-journal/v1"
            and journal["phase"] == "healthy" and journal["ok"] is True
            and journal["sourceSha"] == expected.merge_sha and journal["releaseDigest"] == expected.artifact_sha256
            and journal["channel"] in ("developer", "stable") and _text(journal["version"])
            and all(_text(journal[k]) and journal[k].startswith("/") for k in ("previous", "release"))
            and journal["previous"] != journal["release"]):
        return False
    stamp = journal["updatedAt"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", stamp):
        return False
    return built_at <= datetime.fromisoformat(stamp.replace("Z", "+00:00")) <= observed_at


def _result(items, state, reason):
    digests = tuple(x.evidence_sha256 for x in items)
    if len(set(digests)) != len(digests):
        return Result("UNKNOWN", "REPEATED_RECEIPT")
    limit = min(min(x.expires_at, x.observed_at + x.criterion.max_age) for x in items)
    return Result(state, reason, digests, limit)


def readback(criterion: Criterion, *, reader: Reader, evaluate, now: datetime) -> Result:
    """Use validation-attestation's check_runs.evaluate and trusted readers, never caller JSON."""
    try:
        if type(criterion) is not Criterion or not _utc(now):
            return Result("UNKNOWN", "INVALID_INPUT")
        subject = _subject(criterion)
        if now < criterion.merged_at:
            return Result("UNKNOWN", "FUTURE_PUBLICATION")
        publication = reader.publication(criterion)
        if not _current(publication, Publication, criterion, now):
            return Result("UNKNOWN", "PUBLICATION")
        if not _bound_checks(publication, subject, evaluate):
            return Result("UNKNOWN", "REQUIRED_CHECKS")
        if criterion.stage == "test":
            return _result([publication], "VERIFIED", "REQUIRED_CHECKS")

        release = reader.release(criterion)
        if not (_current(release, Release, criterion, now) and release.source_sha == criterion.merge_sha
                and release.artifact_sha256 == criterion.artifact_sha256 and _utc(release.built_at)
                and criterion.merged_at <= release.built_at <= release.observed_at):
            return Result("UNKNOWN", "RELEASE")
        if criterion.stage == "artifact":
            return _result([publication, release], "VERIFIED", "RELEASE")

        runtime = reader.runtime(criterion)
        if not (_current(runtime, Runtime, criterion, now) and runtime.target == criterion.target
                and runtime.source_sha == criterion.merge_sha and runtime.artifact_sha256 == criterion.artifact_sha256
                and _activated(runtime.journal, criterion, release.built_at, runtime.observed_at)
                and runtime.conclusion in ("success", "failure")):
            return Result("UNKNOWN", "RUNTIME")
        state = "VERIFIED" if runtime.conclusion == "success" else "FAILED"
        return _result([publication, release, runtime], state, "RUNTIME")
    except Exception:  # noqa: BLE001 - malformed or missing private observations stay local to this criterion.
        return Result("UNKNOWN", "UNAVAILABLE")


_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$"
)


def _parse_utc_str(value: Any) -> datetime:
    if type(value) is not str or _RFC3339_UTC_RE.fullmatch(value) is None:
        raise ValueError("timestamp must be RFC3339 UTC")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is not timezone.utc:
        raise ValueError("timestamp must be UTC")
    return dt


def readback_envelope(criterion: Mapping[str, Any], now: str) -> dict[str, Any]:
    """Fail-closed JSON envelope adapter for DockURI criterion_readback.

    Validates secret-freedom, RFC3339 UTC ``now``, and ``Criterion`` subject
    shape. Because caller JSON carries no trusted in-process ``Reader`` or
    ``check_runs.evaluate`` callback, this function ALWAYS returns ``UNKNOWN``
    and never produces ``VERIFIED``, ``FAILED``, closure, or authority.
    """
    try:
        if not isinstance(criterion, Mapping) or type(now) is not str:
            return {"state": "UNKNOWN", "reason": "INVALID_INPUT", "items": []}
        assert_secret_free(dict(criterion))
        parsed_now = _parse_utc_str(now)
        raw_max_age = criterion["max_age_seconds"]
        if isinstance(raw_max_age, bool) or not isinstance(raw_max_age, (int, float)) or raw_max_age <= 0:
            raise ValueError("max_age_seconds must be positive")
        raw_producers = criterion["producers"]
        raw_verifiers = criterion["verifiers"]
        if not isinstance(raw_producers, list) or not isinstance(raw_verifiers, list):
            raise ValueError("producers and verifiers must be lists")
        parsed = Criterion(
            scope=criterion["scope"],
            criterion_id=criterion["criterion_id"],
            criterion_sha256=criterion["criterion_sha256"],
            ticket=criterion["ticket"],
            ticket_revision=criterion["ticket_revision"],
            stage=criterion["stage"],
            policy_sha256=criterion["policy_sha256"],
            profile_sha256=criterion["profile_sha256"],
            artifact_sha256=criterion["artifact_sha256"],
            target=criterion["target"],
            pull_request=criterion["pull_request"],
            head_sha=criterion["head_sha"],
            base_sha=criterion["base_sha"],
            merge_sha=criterion["merge_sha"],
            merged_at=_parse_utc_str(criterion["merged_at"]),
            producers=tuple(raw_producers),
            verifiers=tuple(raw_verifiers),
            max_age=timedelta(seconds=raw_max_age),
        )
        _subject(parsed)
        if parsed_now < parsed.merged_at:
            return {"state": "UNKNOWN", "reason": "FUTURE_PUBLICATION", "items": []}
        return {"state": "UNKNOWN", "reason": "UNTRUSTED_CALLER_JSON_NO_READER", "items": []}
    except Exception:  # noqa: BLE001 - untrusted caller JSON fails closed to UNKNOWN.
        return {"state": "UNKNOWN", "reason": "INVALID_INPUT", "items": []}
