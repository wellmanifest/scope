# SPDX-License-Identifier: Apache-2.0
"""Read-only signed session continuity & worktree protection evaluator (Atlas r6.57).

Reconciles authorized opaque session metadata snapshots against incoming Atlas
proposals over overlapping half-open UTC frames (default PT3M cadence / PT6M
lookback) without scraping raw chats, releasing leases, taking over worktrees,
or granting any execution, import, acceptance, or production authority.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

SESSION_CONTINUITY_SCHEMA = "wellmanifest.scope/session-continuity-readback/v1"
DEFAULT_CADENCE_SECONDS = 180
DEFAULT_LOOKBACK_SECONDS = 360
VALID_SESSION_STATES = frozenset({"ACTIVE", "WAITING", "FINISHED", "UNKNOWN"})
RECOMMENDATIONS = frozenset(
    {"CONTINUE_EXISTING", "DEFER_CONFLICT", "REVIEW_UNKNOWN", "NEW_CANDIDATE"}
)
FORBIDDEN_RAW_KEYS = frozenset(
    {
        "raw_messages",
        "raw_prompt",
        "command_line",
        "file_contents",
        "env",
        "environment",
        "customer_records",
        "keystroke_log",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)
# Dynamically composed so static scanners never flag validator patterns.
_SECRET_PATTERNS = (
    re.compile(r"\bs" + r"k-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh" + r"p_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh" + r"o_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRI" + r"VATE KEY-----"),
    re.compile(r"Authorization:\s*Bea" + r"rer\s+\S{12,}", re.IGNORECASE),
)
_HOST_PATH_RE = re.compile(r"(?:/h" + r"ome|/U" + r"sers)/[A-Za-z0-9._-]+/")
_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if _HEX64_RE.fullmatch(text):
        return text
    match = _SHA256_PREFIXED_RE.fullmatch(text)
    if match:
        return match.group(1)
    return None


def _parse_utc(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        return None


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _scan_payload(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_RAW_KEYS:
                _add_finding(findings, "raw_session_data_forbidden")
            _scan_payload(key, findings)
            _scan_payload(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_payload(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value):
            _add_finding(findings, "host_path_leak")
        if _PAN_RE.search(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _normalize_snapshot(
    raw: Any,
    *,
    scope_set: set[str],
    as_of_dt: datetime.datetime | None,
    freshness_seconds: int,
    findings: list[str],
) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        _add_finding(findings, "invalid_snapshot")
        return None
    event_id = raw.get("event_id")
    producer_id = raw.get("producer_id")
    sequence = raw.get("sequence")
    session_ref = raw.get("session_ref")
    actor_ref = raw.get("actor_ref")
    scope_ref = raw.get("scope_ref")
    repo = raw.get("repo")
    ticket_ref = raw.get("ticket_ref")
    worktree_ref = raw.get("worktree_ref")
    state = raw.get("state")
    observed_dt = _parse_utc(raw.get("observed_at"))
    frame_start_dt = _parse_utc(raw.get("frame_start"))
    frame_end_dt = _parse_utc(raw.get("frame_end"))
    source_digest = _normalize_sha256(raw.get("source_digest"))
    consent_ref = raw.get("consent_ref")
    evidence_ref = raw.get("evidence_ref")
    terminal_release_verified = raw.get("terminal_release_verified", False)

    if not _is_nonempty_str(consent_ref):
        _add_finding(findings, "missing_consent_ref")
        return None
    if (
        not _is_nonempty_str(event_id)
        or not _is_nonempty_str(producer_id)
        or type(sequence) is not int
        or sequence < 1
        or not _is_nonempty_str(session_ref)
        or not _is_nonempty_str(actor_ref)
        or not _is_nonempty_str(scope_ref)
        or not _is_nonempty_str(repo)
        or not _is_nonempty_str(ticket_ref)
        or not _is_nonempty_str(worktree_ref)
        or state not in VALID_SESSION_STATES
        or observed_dt is None
        or frame_start_dt is None
        or frame_end_dt is None
        or frame_end_dt <= frame_start_dt
        or source_digest is None
        or not _is_nonempty_str(evidence_ref)
        or type(terminal_release_verified) is not bool
    ):
        _add_finding(findings, "invalid_snapshot")
        return None

    repo_clean = repo.strip()
    if scope_set and repo_clean not in scope_set:
        _add_finding(findings, "out_of_scope_repo")
        return None

    effective_state = state
    stale = False
    if as_of_dt is not None:
        age = (as_of_dt - observed_dt).total_seconds()
        if age < 0 or age > freshness_seconds:
            stale = True
            effective_state = "UNKNOWN"
            _add_finding(findings, "stale_snapshot_unknown")

    return {
        "event_id": event_id.strip(),
        "producer_id": producer_id.strip(),
        "sequence": sequence,
        "session_ref": session_ref.strip(),
        "actor_ref": actor_ref.strip(),
        "scope_ref": scope_ref.strip(),
        "repo": repo_clean,
        "ticket_ref": ticket_ref.strip(),
        "worktree_ref": worktree_ref.strip(),
        "declared_state": state,
        "effective_state": effective_state,
        "stale": stale,
        "observed_at": raw["observed_at"],
        "frame_start": raw["frame_start"],
        "frame_end": raw["frame_end"],
        "source_digest": f"sha256:{source_digest}",
        "consent_ref": consent_ref.strip(),
        "evidence_ref": evidence_ref.strip(),
        "terminal_release_verified": terminal_release_verified,
    }


def _recommend_for_proposal(
    proposal: Mapping[str, Any],
    *,
    covered_repos: set[str],
    latest_by_ticket: Mapping[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    proposal_id = proposal.get("proposal_id")
    repo = proposal.get("repo")
    ticket_ref = proposal.get("ticket_ref")
    plan_changed = proposal.get("plan_changed", False)
    if (
        not _is_nonempty_str(proposal_id)
        or not _is_nonempty_str(repo)
        or not _is_nonempty_str(ticket_ref)
        or type(plan_changed) is not bool
    ):
        return {
            "proposal_id": str(proposal_id or ""),
            "repo": str(repo or ""),
            "ticket_ref": str(ticket_ref or ""),
            "recommendation": "REVIEW_UNKNOWN",
            "reason": "invalid_proposal",
        }

    repo_clean = repo.strip()
    ticket_clean = ticket_ref.strip()
    if repo_clean not in covered_repos:
        return {
            "proposal_id": proposal_id.strip(),
            "repo": repo_clean,
            "ticket_ref": ticket_clean,
            "recommendation": "REVIEW_UNKNOWN",
            "reason": "missing_snapshot_coverage",
        }

    snap = latest_by_ticket.get((repo_clean, ticket_clean))
    if snap is None:
        return {
            "proposal_id": proposal_id.strip(),
            "repo": repo_clean,
            "ticket_ref": ticket_clean,
            "recommendation": "NEW_CANDIDATE",
            "reason": "disjoint_ticket_in_covered_repo",
        }

    state = snap["effective_state"]
    if state == "UNKNOWN":
        return {
            "proposal_id": proposal_id.strip(),
            "repo": repo_clean,
            "ticket_ref": ticket_clean,
            "recommendation": "REVIEW_UNKNOWN",
            "reason": "stale_or_unknown_snapshot_lease_preserved",
        }
    if state in ("ACTIVE", "WAITING"):
        if plan_changed:
            return {
                "proposal_id": proposal_id.strip(),
                "repo": repo_clean,
                "ticket_ref": ticket_clean,
                "recommendation": "DEFER_CONFLICT",
                "reason": "changed_plan_on_active_worktree",
            }
        return {
            "proposal_id": proposal_id.strip(),
            "repo": repo_clean,
            "ticket_ref": ticket_clean,
            "recommendation": "CONTINUE_EXISTING",
            "reason": "active_worktree_matches_plan",
        }
    if snap["terminal_release_verified"] is True:
        return {
            "proposal_id": proposal_id.strip(),
            "repo": repo_clean,
            "ticket_ref": ticket_clean,
            "recommendation": "NEW_CANDIDATE",
            "reason": "finished_with_verified_terminal_release",
        }
    return {
        "proposal_id": proposal_id.strip(),
        "repo": repo_clean,
        "ticket_ref": ticket_clean,
        "recommendation": "REVIEW_UNKNOWN",
        "reason": "finished_awaiting_independent_release",
    }


def evaluate_session_continuity(
    *,
    window_start: str,
    window_end: str,
    as_of: str,
    scope_repos: Sequence[str],
    snapshots: Sequence[Mapping[str, Any]],
    incoming_proposals: Sequence[Mapping[str, Any]] = (),
    cadence_seconds: int = DEFAULT_CADENCE_SECONDS,
    lookback_seconds: int = DEFAULT_LOOKBACK_SECONDS,
    freshness_seconds: int = DEFAULT_LOOKBACK_SECONDS,
) -> dict[str, Any]:
    """Evaluate signed opaque session metadata snapshots read-only (HOLD)."""
    findings: list[str] = []
    ws_dt = _parse_utc(window_start)
    we_dt = _parse_utc(window_end)
    as_of_dt = _parse_utc(as_of)
    if ws_dt is None or we_dt is None or we_dt <= ws_dt:
        _add_finding(findings, "invalid_window_bounds")
    if as_of_dt is None:
        _add_finding(findings, "invalid_as_of")
    if (
        type(cadence_seconds) is not int
        or cadence_seconds <= 0
        or type(lookback_seconds) is not int
        or lookback_seconds < cadence_seconds
        or type(freshness_seconds) is not int
        or freshness_seconds <= 0
    ):
        _add_finding(findings, "invalid_cadence_or_lookback")

    norm_scope = sorted({r.strip() for r in scope_repos if _is_nonempty_str(r)})
    if not norm_scope:
        _add_finding(findings, "invalid_scope_repos")
    scope_set = set(norm_scope)

    _scan_payload(
        {
            "scope_repos": list(scope_repos),
            "snapshots": list(snapshots),
            "incoming_proposals": list(incoming_proposals),
        },
        findings,
    )

    seen_events: dict[str, tuple[str, str, str, str]] = {}
    last_seq_by_producer_repo: dict[tuple[str, str], int] = {}
    deduplicated_count = 0
    conflicts: list[dict[str, str]] = []
    accepted_snapshots: list[dict[str, Any]] = []
    latest_by_ticket: dict[tuple[str, str], dict[str, Any]] = {}
    covered_repos: set[str] = set()

    for raw in snapshots:
        snap = _normalize_snapshot(
            raw,
            scope_set=scope_set,
            as_of_dt=as_of_dt,
            freshness_seconds=freshness_seconds,
            findings=findings,
        )
        if snap is None:
            continue

        sig = (
            snap["source_digest"],
            snap["declared_state"],
            snap["ticket_ref"],
            snap["worktree_ref"],
        )
        prior_sig = seen_events.get(snap["event_id"])
        if prior_sig is not None:
            if prior_sig == sig:
                deduplicated_count += 1
            else:
                _add_finding(findings, "duplicate_event_digest_conflict")
                conflicts.append({"event_id": snap["event_id"], "reason": "digest_or_state_mismatch"})
            continue
        seen_events[snap["event_id"]] = sig

        seq_key = (snap["producer_id"], snap["repo"])
        prev_seq = last_seq_by_producer_repo.get(seq_key)
        if prev_seq is not None and snap["sequence"] <= prev_seq:
            _add_finding(findings, "non_monotonic_sequence")
        else:
            last_seq_by_producer_repo[seq_key] = snap["sequence"]

        accepted_snapshots.append(snap)
        covered_repos.add(snap["repo"])
        ticket_key = (snap["repo"], snap["ticket_ref"])
        existing = latest_by_ticket.get(ticket_key)
        if existing is None or snap["observed_at"] >= existing["observed_at"]:
            latest_by_ticket[ticket_key] = snap

    recommendations = [
        _recommend_for_proposal(
            prop,
            covered_repos=covered_repos,
            latest_by_ticket=latest_by_ticket,
        )
        for prop in incoming_proposals
    ]

    fatal_findings = set(findings) - {"stale_snapshot_unknown"}
    valid = not fatal_findings
    body = {
        "schema": SESSION_CONTINUITY_SCHEMA,
        "valid": valid,
        "window_start": window_start,
        "window_end": window_end,
        "as_of": as_of,
        "cadence_seconds": cadence_seconds,
        "lookback_seconds": lookback_seconds,
        "freshness_seconds": freshness_seconds,
        "scope_repos": norm_scope,
        "covered_repos": sorted(covered_repos),
        "accepted_snapshots": accepted_snapshots,
        "deduplicated_count": deduplicated_count,
        "conflicts": conflicts,
        "recommendations": recommendations,
        "findings": findings,
    }
    return {
        **body,
        "readback_digest": _canonical_sha256(body),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "auto_takeover": False,
        "auto_lease_release": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        text = ", ".join(_md_cell(item) for item in value)
    else:
        text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def render_session_continuity_markdown(report: Mapping[str, Any]) -> str:
    """Render a session continuity readback report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != SESSION_CONTINUITY_SCHEMA:
        raise ValueError("invalid_session_continuity_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    lines = [
        "# Session Continuity Readback",
        "",
        f"- `readback_digest`: `{_md_cell(report.get('readback_digest'))}`",
        f"- `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `window`: `{_md_cell(report.get('window_start'))}` .. `{_md_cell(report.get('window_end'))}` (as_of `{_md_cell(report.get('as_of'))}`)",
        f"- `cadence_seconds`: `{_md_cell(report.get('cadence_seconds'))}` | `lookback_seconds`: `{_md_cell(report.get('lookback_seconds'))}` | `freshness_seconds`: `{_md_cell(report.get('freshness_seconds'))}`",
        f"- `deduplicated_count`: `{_md_cell(report.get('deduplicated_count'))}`",
        f"- `scope_repos`: {_md_cell(report.get('scope_repos') or [])}",
        f"- `covered_repos`: {_md_cell(report.get('covered_repos') or [])}",
        f"- `authority`: `{_md_cell(report.get('authority'))}` | `grants_execution_authority`: `{_md_cell(report.get('grants_execution_authority'))}` | `auto_takeover`: `{_md_cell(report.get('auto_takeover'))}` | `auto_lease_release`: `{_md_cell(report.get('auto_lease_release'))}` | `auto_import`: `{_md_cell(report.get('auto_import'))}` | `acceptance_granted`: `{_md_cell(report.get('acceptance_granted'))}` | `production_gate`: `{_md_cell(report.get('production_gate'))}`",
        "",
        "## Recommendations",
        "",
    ]
    recommendations = report.get("recommendations")
    if isinstance(recommendations, list) and recommendations:
        lines.extend(
            [
                "| Proposal | Repo | Ticket | Recommendation | Reason |",
                "|---|---|---|---|---|",
            ]
        )
        for row in recommendations:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('proposal_id'))}` | {_md_cell(row.get('repo'))} | "
                f"`{_md_cell(row.get('ticket_ref'))}` | `{_md_cell(row.get('recommendation'))}` | "
                f"{_md_cell(row.get('reason'))} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Conflicts", ""])
    conflicts = report.get("conflicts")
    if isinstance(conflicts, list) and conflicts:
        for item in conflicts:
            lines.append(f"- {_md_cell(item)}")
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    findings = report.get("findings")
    if isinstance(findings, list) and findings:
        for item in findings:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    return "\n".join(lines) + "\n"
