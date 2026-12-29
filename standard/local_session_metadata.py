# SPDX-License-Identifier: Apache-2.0
"""Opt-in read-only local session metadata collector (Atlas r6.58 item 6).

Reads strictly authorized ``wellmanifest.change-lease/v1`` metadata files under
``<repo_root>/.subactor/leases/*.json`` for an explicitly consented scope and
projects pseudonymized snapshots compatible with
``standard/session_continuity.py:evaluate_session_continuity``. Never reads raw
chats or shell streams, never follows symlinks, never exposes host paths, never
treats local ``phase == "released"`` alone as verified terminal release, and
always returns HOLD invariants.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

LOCAL_SESSION_METADATA_SCHEMA = "wellmanifest.scope/local-session-metadata-collection/v1"
LEASE_SCHEMA = "wellmanifest.change-lease/v1"
LEGACY_V5_LEASE_SCHEMA = "wellmanifest.worktrees/v5"
_LEGACY_V5_LAYOUT_PATH_KEYS = frozenset(
    {"primaryCheckout", "worktreesRoot", "worktreePath", "leaseRoot", "leasePath"}
)
DEFAULT_CADENCE_SECONDS = 180
DEFAULT_LOOKBACK_SECONDS = 360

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

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)$"
)
_ALLOCATION_SESSION_RE = re.compile(
    r"^allocation-\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z-\d+-[0-9a-f]{8,16}$",
    re.ASCII,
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


def _pseudonym(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_repo_slug(value: Any) -> bool:
    return (
        isinstance(value, str)
        and ".." not in value
        and bool(_REPO_SLUG_RE.fullmatch(value.strip()))
    )


def _parse_utc(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        return None


def _normalize_utc(value: Any) -> str | None:
    dt = _parse_utc(value)
    if dt is None or dt.tzinfo is None:
        return None
    iso = dt.astimezone(datetime.timezone.utc).isoformat()
    if iso.endswith("+00:00"):
        return iso[:-6] + "Z"
    return iso


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _passes_luhn(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _has_luhn_pan(text: str) -> bool:
    for match in _PAN_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if ch.isdigit())
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            return True
    return False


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
        if not _ALLOCATION_SESSION_RE.fullmatch(value.strip()) and _has_luhn_pan(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _map_phase(phase: Any) -> str:
    if not isinstance(phase, str):
        return "UNKNOWN"
    norm = phase.strip().lower()
    if norm in ("claimed", "active", "publication"):
        return "ACTIVE"
    if norm in ("waiting", "paused"):
        return "WAITING"
    if norm == "released":
        return "FINISHED"
    return "UNKNOWN"


def _load_strict_json(raw_bytes: bytes) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, val in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = val
        return result

    return json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=unique_object)


def _build_result(
    *,
    repo: str,
    scope_ref: str,
    producer_id: str,
    consent_ref: str,
    window_start: str,
    window_end: str,
    as_of: str,
    cadence_seconds: int,
    lookback_seconds: int,
    leases_scanned: int,
    leases_skipped: int,
    snapshots: list[dict[str, Any]],
    findings: list[str],
) -> dict[str, Any]:
    valid = not findings
    body = {
        "schema": LOCAL_SESSION_METADATA_SCHEMA,
        "valid": valid,
        "status": "COLLECTED" if valid else "HOLD",
        "repo": repo,
        "scope_ref": scope_ref,
        "producer_id": producer_id,
        "consent_ref": consent_ref,
        "window_start": window_start,
        "window_end": window_end,
        "as_of": as_of,
        "cadence_seconds": cadence_seconds,
        "lookback_seconds": lookback_seconds,
        "leases_scanned": leases_scanned,
        "leases_skipped": leases_skipped,
        "snapshots": snapshots,
        "findings": findings,
    }
    return {
        **body,
        "collection_digest": _canonical_sha256(body),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "auto_takeover": False,
        "auto_lease_release": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def collect_local_session_metadata(
    *,
    repo_root: str | Path,
    repo: str,
    scope_ref: str,
    producer_id: str,
    consent_ref: str,
    window_start: str,
    window_end: str,
    as_of: str,
    cadence_seconds: int = DEFAULT_CADENCE_SECONDS,
    lookback_seconds: int = DEFAULT_LOOKBACK_SECONDS,
    include_released: bool = False,
    verified_terminal_tickets: Sequence[str] = (),
    max_leases: int = 200,
) -> dict[str, Any]:
    """Collect read-only pseudonymized lease snapshots for an opted-in repository."""
    findings: list[str] = []

    norm_repo = repo.strip() if isinstance(repo, str) else ""
    norm_scope = scope_ref.strip() if isinstance(scope_ref, str) else ""
    norm_producer = producer_id.strip() if isinstance(producer_id, str) else ""
    norm_consent = consent_ref.strip() if isinstance(consent_ref, str) else ""

    if not _is_nonempty_str(norm_consent):
        _add_finding(findings, "missing_consent_ref")
    if not _is_valid_repo_slug(norm_repo):
        _add_finding(findings, "invalid_repo_slug")
    if not _is_nonempty_str(norm_scope):
        _add_finding(findings, "invalid_scope_ref")
    if not _is_nonempty_str(norm_producer):
        _add_finding(findings, "invalid_producer_id")

    ws_dt = _parse_utc(window_start)
    we_dt = _parse_utc(window_end)
    as_of_dt = _parse_utc(as_of)
    if ws_dt is None or we_dt is None or as_of_dt is None or we_dt <= ws_dt:
        _add_finding(findings, "invalid_window")

    if (
        type(cadence_seconds) is not int
        or cadence_seconds < 1
        or type(lookback_seconds) is not int
        or lookback_seconds < cadence_seconds
        or type(max_leases) is not int
        or max_leases < 1
    ):
        _add_finding(findings, "invalid_window_parameters")

    if type(include_released) is not bool:
        _add_finding(findings, "invalid_include_released")

    _scan_payload(
        {
            "repo": repo,
            "scope_ref": scope_ref,
            "producer_id": producer_id,
            "consent_ref": consent_ref,
            "verified_terminal_tickets": list(verified_terminal_tickets),
        },
        findings,
    )

    verified_terminal_set = {
        item.strip() for item in verified_terminal_tickets if _is_nonempty_str(item)
    }

    snapshots: list[dict[str, Any]] = []
    leases_scanned = 0
    leases_skipped = 0

    if not findings:
        root_path = Path(repo_root) if isinstance(repo_root, (str, Path)) else None
        if root_path is None:
            _add_finding(findings, "invalid_repo_root")
        elif root_path.is_symlink():
            _add_finding(findings, "symlink_forbidden")
        elif not root_path.exists() or not root_path.is_dir():
            _add_finding(findings, "invalid_repo_root")
        else:
            subactor_dir = root_path / ".subactor"
            leases_dir = subactor_dir / "leases"
            if subactor_dir.is_symlink() or leases_dir.is_symlink():
                _add_finding(findings, "symlink_forbidden")
            elif not leases_dir.exists() or not leases_dir.is_dir():
                _add_finding(findings, "leases_directory_missing")
            else:
                lease_files = sorted(
                    p for p in leases_dir.iterdir() if p.name.endswith(".json")
                )
                if len(lease_files) > max_leases:
                    _add_finding(findings, "max_leases_exceeded")
                    lease_files = lease_files[:max_leases]

                for lease_path in lease_files:
                    if lease_path.is_symlink():
                        _add_finding(findings, "symlink_forbidden")
                        continue
                    if not lease_path.is_file():
                        _add_finding(findings, "invalid_lease_record")
                        continue
                    leases_scanned += 1
                    try:
                        raw_bytes = lease_path.read_bytes()
                        data = _load_strict_json(raw_bytes)
                    except (OSError, UnicodeDecodeError, ValueError):
                        _add_finding(findings, "invalid_lease_record")
                        continue

                    if not isinstance(data, Mapping):
                        _add_finding(findings, "invalid_lease_record")
                        continue

                    schema_val = data.get("schema")
                    if schema_val == LEASE_SCHEMA:
                        _scan_payload(data, findings)

                        lease_repo = data.get("repositoryRef")
                        if lease_repo is not None and (
                            not isinstance(lease_repo, str) or lease_repo.strip() != norm_repo
                        ):
                            _add_finding(findings, "repo_mismatch_in_lease")
                            continue

                        raw_phase = data.get("phase")
                        state = _map_phase(raw_phase)
                        if state == "FINISHED" and not include_released:
                            leases_skipped += 1
                            continue

                        ticket_id = data.get("ticketId")
                        owner_actor = data.get("ownerActor")
                        owner_session = data.get("ownerSession")
                        worktree_id = data.get("worktreeId")
                        lease_rev = data.get("leaseRevision")
                        observed_at = _normalize_utc(data.get("heartbeatAt") or data.get("issuedAt"))

                        if (
                            not _is_nonempty_str(ticket_id)
                            or not _is_nonempty_str(owner_actor)
                            or not _is_nonempty_str(owner_session)
                            or not _is_nonempty_str(worktree_id)
                            or type(lease_rev) is not int
                            or lease_rev < 1
                            or observed_at is None
                        ):
                            _add_finding(findings, "invalid_lease_record")
                            continue
                    elif (
                        schema_val == LEGACY_V5_LEASE_SCHEMA
                        and data.get("kind") == "layout-record"
                    ):
                        safe_data = {
                            k: v for k, v in data.items() if k not in _LEGACY_V5_LAYOUT_PATH_KEYS
                        }
                        _scan_payload(safe_data, findings)

                        lease_repo = data.get("repository")
                        if lease_repo is not None and (
                            not isinstance(lease_repo, str) or lease_repo.strip() != norm_repo
                        ):
                            _add_finding(findings, "repo_mismatch_in_lease")
                            continue

                        raw_phase = data.get("state")
                        state = _map_phase(raw_phase)
                        if state == "FINISHED" and not include_released:
                            leases_skipped += 1
                            continue

                        ticket_id = data.get("ticket")
                        slug = data.get("slug")
                        owner_actor = data.get("owner")
                        owner_session = owner_actor
                        lease_rev = data.get("revision")
                        observed_at = _normalize_utc(
                            data.get("releasedAt") or data.get("createdAt")
                        )

                        if (
                            not _is_nonempty_str(ticket_id)
                            or not _is_nonempty_str(slug)
                            or not _is_nonempty_str(owner_actor)
                            or type(lease_rev) is not int
                            or lease_rev < 1
                            or observed_at is None
                        ):
                            _add_finding(findings, "invalid_lease_record")
                            continue
                        worktree_id = f"{ticket_id.strip()}--{slug.strip()}"
                    else:
                        _add_finding(findings, "invalid_lease_record")
                        continue

                    source_digest = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
                    ticket_clean = ticket_id.strip()
                    terminal_verified = bool(
                        state == "FINISHED" and ticket_clean in verified_terminal_set
                    )
                    snapshots.append(
                        {
                            "event_id": (
                                f"lease:{norm_repo}:{ticket_clean}"
                                f":r{lease_rev}:{source_digest[7:19]}"
                            ),
                            "producer_id": norm_producer,
                            "sequence": len(snapshots) + 1,
                            "session_ref": _pseudonym("sess", owner_session.strip()),
                            "actor_ref": _pseudonym("actor", owner_actor.strip()),
                            "scope_ref": norm_scope,
                            "repo": norm_repo,
                            "ticket_ref": ticket_clean,
                            "worktree_ref": _pseudonym("wt", worktree_id.strip()),
                            "state": state,
                            "observed_at": observed_at,
                            "frame_start": window_start,
                            "frame_end": window_end,
                            "source_digest": source_digest,
                            "consent_ref": norm_consent,
                            "evidence_ref": f"lease-file:{lease_path.name}",
                            "terminal_release_verified": terminal_verified,
                        }
                    )

    return _build_result(
        repo=norm_repo,
        scope_ref=norm_scope,
        producer_id=norm_producer,
        consent_ref=norm_consent,
        window_start=window_start,
        window_end=window_end,
        as_of=as_of,
        cadence_seconds=cadence_seconds,
        lookback_seconds=lookback_seconds,
        leases_scanned=leases_scanned,
        leases_skipped=leases_skipped,
        snapshots=snapshots,
        findings=findings,
    )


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


def render_local_session_metadata_markdown(report: Mapping[str, Any]) -> str:
    """Render a local session metadata collection report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != LOCAL_SESSION_METADATA_SCHEMA:
        raise ValueError("invalid_local_session_metadata_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    lines = [
        "# Local Session Metadata Collection",
        "",
        f"- `collection_digest`: `{_md_cell(report.get('collection_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `repo`: `{_md_cell(report.get('repo'))}` | `scope_ref`: `{_md_cell(report.get('scope_ref'))}`",
        f"- `producer_id`: `{_md_cell(report.get('producer_id'))}` | `consent_ref`: `{_md_cell(report.get('consent_ref'))}`",
        f"- `window`: `{_md_cell(report.get('window_start'))}` .. `{_md_cell(report.get('window_end'))}` (as_of `{_md_cell(report.get('as_of'))}`)",
        f"- `cadence_seconds`: `{_md_cell(report.get('cadence_seconds'))}` | `lookback_seconds`: `{_md_cell(report.get('lookback_seconds'))}`",
        f"- `leases_scanned`: `{_md_cell(report.get('leases_scanned'))}` | `leases_skipped`: `{_md_cell(report.get('leases_skipped'))}`",
        f"- `authority`: `{_md_cell(report.get('authority'))}` | `grants_execution_authority`: `{_md_cell(report.get('grants_execution_authority'))}` | `auto_takeover`: `{_md_cell(report.get('auto_takeover'))}` | `auto_lease_release`: `{_md_cell(report.get('auto_lease_release'))}` | `auto_import`: `{_md_cell(report.get('auto_import'))}` | `acceptance_granted`: `{_md_cell(report.get('acceptance_granted'))}` | `production_gate`: `{_md_cell(report.get('production_gate'))}`",
        "",
        "## Snapshots",
        "",
    ]
    snapshots = report.get("snapshots")
    if isinstance(snapshots, list) and snapshots:
        lines.extend(
            [
                "| Seq | Ticket | State | Observed At | Worktree Ref | Terminal Verified | Evidence Ref |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for row in snapshots:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('sequence'))}` | `{_md_cell(row.get('ticket_ref'))}` | "
                f"`{_md_cell(row.get('state'))}` | `{_md_cell(row.get('observed_at'))}` | "
                f"`{_md_cell(row.get('worktree_ref'))}` | `{_md_cell(row.get('terminal_release_verified'))}` | "
                f"`{_md_cell(row.get('evidence_ref'))}` |"
            )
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
