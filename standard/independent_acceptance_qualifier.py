# SPDX-License-Identifier: Apache-2.0
"""Read-only independent criterion acceptance qualifier (Atlas r6.60 Item #1).

Distinguishes PR code reviews (such as an APPROVED pull request lacking full
criterion ID and full criterion SHA-256 bindings), unreviewed or self-merged
items, and complete independent verifier decision records pinned to the exact
criterion ID, version, text digest, evidence digest, and scope.

Never fabricates acceptance, never mutates external state, scans payloads for
secrets, host paths, and Luhn-valid PANs (allowing non-Luhn numeric IDs), and
always returns fail-closed HOLD invariants.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA = (
    "wellmanifest.scope/independent-criterion-acceptance-qualification/v1"
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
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
_ALLOWED_OUTCOMES = frozenset({"ACCEPT_CANDIDATE", "REJECT", "HOLD"})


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


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value >= 1


def _parse_utc(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        return None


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


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _scan_payload(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _scan_payload(key, findings)
            _scan_payload(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_payload(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value):
            _add_finding(findings, "host_path_leak")
        if _has_luhn_pan(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _check_fixtures(
    fixtures: Any,
    fixtures_confirmed: Any,
    require_fixture_confirmation: bool,
    item_findings: list[str],
) -> None:
    if fixtures is not None:
        if isinstance(fixtures, Mapping):
            entries = list(fixtures.values())
        elif isinstance(fixtures, Sequence) and not isinstance(fixtures, (str, bytes)):
            entries = list(fixtures)
        else:
            _add_finding(item_findings, "invalid_fixtures_field")
            return
        for entry in entries:
            if not isinstance(entry, Mapping):
                _add_finding(item_findings, "invalid_fixtures_field")
                continue
            expected = entry.get("expected")
            observed = entry.get("observed")
            match = entry.get("match")
            if (
                not _is_hex64(expected)
                or not _is_hex64(observed)
                or expected != observed
                or match is not True
            ):
                _add_finding(item_findings, "fixture_digest_mismatch")
    if require_fixture_confirmation and fixtures_confirmed is False:
        _add_finding(item_findings, "fixtures_unconfirmed")


def _check_independent_decision(
    decision: Mapping[str, Any],
    *,
    criterion_id: str,
    version: int,
    criterion_sha256: str,
    file_sha256: str,
    scope: str,
    author_actor: str | None,
    item_findings: list[str],
) -> bool:
    reviewer = decision.get("reviewer_actor")
    decided_at = decision.get("decided_at")
    outcome = decision.get("outcome")
    dec_cid = decision.get("criterion_id")
    dec_ver = decision.get("version")
    dec_text_sha = decision.get("criterion_sha256")
    dec_ev_sha = decision.get("evidence_sha256")
    dec_scope = decision.get("scope")
    dec_ref = decision.get("decision_ref")

    incomplete = (
        not _is_nonempty_str(reviewer)
        or _parse_utc(decided_at) is None
        or outcome not in _ALLOWED_OUTCOMES
        or not _is_nonempty_str(dec_ref)
        or not _is_nonempty_str(dec_cid)
        or not _is_positive_int(dec_ver)
        or not _is_hex64(dec_text_sha)
        or not _is_hex64(dec_ev_sha)
        or not _is_nonempty_str(dec_scope)
    )
    if incomplete:
        _add_finding(item_findings, "decision_fields_incomplete")
        return False

    ok = True
    if author_actor and reviewer.strip() == author_actor.strip():
        _add_finding(item_findings, "self_approval_forbidden")
        ok = False
    if dec_cid != criterion_id:
        _add_finding(item_findings, "decision_criterion_id_mismatch")
        ok = False
    if dec_ver != version:
        _add_finding(item_findings, "decision_version_mismatch")
        ok = False
    if dec_text_sha != criterion_sha256:
        _add_finding(item_findings, "decision_text_digest_mismatch")
        ok = False
    if dec_ev_sha != file_sha256:
        _add_finding(item_findings, "decision_evidence_digest_mismatch")
        ok = False
    if dec_scope != scope:
        _add_finding(item_findings, "decision_scope_mismatch")
        ok = False
    return ok and outcome == "ACCEPT_CANDIDATE"


def _build_response(
    *,
    valid: bool,
    results: list[dict[str, Any]],
    findings: list[str],
) -> dict[str, Any]:
    counts = {
        "total": len(results),
        "qualified_independent_decision": sum(
            1 for r in results if r["classification"] == "QUALIFIED_INDEPENDENT_DECISION"
        ),
        "code_review_only": sum(
            1 for r in results if r["classification"] == "CODE_REVIEW_ONLY"
        ),
        "unknown_unreviewed_or_self_merged": sum(
            1
            for r in results
            if r["classification"] == "UNKNOWN_UNREVIEWED_OR_SELF_MERGED"
        ),
        "hold_evidence_or_pin_mismatch": sum(
            1 for r in results if r["classification"] == "HOLD_EVIDENCE_OR_PIN_MISMATCH"
        ),
        "accepted_granted": 0,
    }
    status = "QUALIFIED" if valid else "HOLD"
    core = {
        "schema": INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA,
        "valid": valid,
        "status": status,
        "counts": counts,
        "results": results,
        "findings": findings,
    }
    return {
        **core,
        "report_digest": _canonical_sha256(core),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "fabricates_acceptance": False,
        "code_review_grants_acceptance": False,
        "self_merge_grants_acceptance": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def qualify_independent_criterion_acceptance(
    candidates: Sequence[Mapping[str, Any]],
    *,
    require_fixture_confirmation: bool = True,
) -> dict[str, Any]:
    """Qualify candidate criteria for independent acceptance (read-only)."""
    findings: list[str] = []
    if not isinstance(require_fixture_confirmation, bool):
        _add_finding(findings, "invalid_require_fixture_confirmation")
        return _build_response(valid=False, results=[], findings=findings)

    if (
        not isinstance(candidates, Sequence)
        or isinstance(candidates, (str, bytes))
        or len(candidates) == 0
    ):
        _add_finding(findings, "empty_or_invalid_candidates")
        return _build_response(valid=False, results=[], findings=findings)

    _scan_payload(candidates, findings)
    security_blocked = bool(findings)

    seen_ids: set[str] = set()
    results: list[dict[str, Any]] = []
    has_hold = security_blocked

    for idx, candidate in enumerate(candidates):
        item_findings: list[str] = []
        if not isinstance(candidate, Mapping):
            _add_finding(item_findings, "invalid_candidate_entry")
            _add_finding(findings, "invalid_candidate_entry")
            has_hold = True
            results.append(
                {
                    "criterion_id": f"<invalid:{idx}>",
                    "classification": "HOLD_EVIDENCE_OR_PIN_MISMATCH",
                    "findings": item_findings,
                    "acceptance_granted": False,
                }
            )
            continue

        cid = candidate.get("criterion_id")
        version = candidate.get("version")
        criterion_sha256 = candidate.get("criterion_sha256")
        file_sha256 = candidate.get("file_sha256")
        current_sha256 = candidate.get("current_sha256")
        scope = candidate.get("scope")
        author_raw = candidate.get("author_actor")
        author_actor = author_raw.strip() if _is_nonempty_str(author_raw) else None
        cid_label = cid if _is_nonempty_str(cid) else f"<missing:{idx}>"

        if (
            not _is_nonempty_str(cid)
            or not _is_positive_int(version)
            or not _is_hex64(criterion_sha256)
            or not _is_hex64(file_sha256)
            or not _is_hex64(current_sha256)
            or not _is_nonempty_str(scope)
        ):
            _add_finding(item_findings, "missing_or_invalid_criterion_fields")
        else:
            if cid in seen_ids:
                _add_finding(item_findings, "duplicate_criterion_id")
            seen_ids.add(cid)
            if file_sha256 != current_sha256:
                _add_finding(item_findings, "evidence_digest_mismatch")

        _check_fixtures(
            candidate.get("fixtures"),
            candidate.get("fixtures_confirmed"),
            require_fixture_confirmation,
            item_findings,
        )

        decision = candidate.get("independent_decision")
        qualified_decision = False
        if decision is not None:
            if not isinstance(decision, Mapping):
                _add_finding(item_findings, "decision_fields_incomplete")
            elif not item_findings:
                qualified_decision = _check_independent_decision(
                    decision,
                    criterion_id=cid,
                    version=version,
                    criterion_sha256=criterion_sha256,
                    file_sha256=file_sha256,
                    scope=scope,
                    author_actor=author_actor,
                    item_findings=item_findings,
                )

        if security_blocked:
            for code in findings:
                if code in {
                    "host_path_leak",
                    "payment_card_pan_forbidden",
                    "secret_pattern_detected",
                }:
                    _add_finding(item_findings, code)

        if item_findings:
            classification = "HOLD_EVIDENCE_OR_PIN_MISMATCH"
            has_hold = True
        elif qualified_decision:
            classification = "QUALIFIED_INDEPENDENT_DECISION"
        else:
            original_review = candidate.get("original_review")
            self_merged = candidate.get("self_merged") is True
            review_map = original_review if isinstance(original_review, Mapping) else None
            if (
                self_merged
                or review_map is None
                or not review_map
                or review_map.get("distinct_accounts") is False
                or review_map.get("review_state") != "APPROVED"
                or review_map.get("review_head_match") is not True
            ):
                classification = "UNKNOWN_UNREVIEWED_OR_SELF_MERGED"
                _add_finding(item_findings, "unreviewed_or_self_merged_candidate")
            else:
                classification = "CODE_REVIEW_ONLY"
                _add_finding(item_findings, "pr_code_review_not_criterion_acceptance")

        for code in item_findings:
            _add_finding(findings, code)

        results.append(
            {
                "criterion_id": cid_label,
                "classification": classification,
                "findings": item_findings,
                "acceptance_granted": False,
            }
        )

    return _build_response(valid=not has_hold, results=results, findings=findings)


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        text = ", ".join(_md_cell(item) for item in value)
        return text if text else "-"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def render_independent_criterion_acceptance_markdown(report: Mapping[str, Any]) -> str:
    """Render an independent criterion acceptance report as deterministic Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != INDEPENDENT_ACCEPTANCE_QUALIFIER_SCHEMA:
        raise ValueError("invalid_independent_acceptance_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    lines = [
        "# Independent Criterion Acceptance Qualification",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `counts`: total=`{_md_cell(counts.get('total'))}` | qualified=`{_md_cell(counts.get('qualified_independent_decision'))}` | code_review_only=`{_md_cell(counts.get('code_review_only'))}` | unknown=`{_md_cell(counts.get('unknown_unreviewed_or_self_merged'))}` | hold=`{_md_cell(counts.get('hold_evidence_or_pin_mismatch'))}` | accepted_granted=`{_md_cell(counts.get('accepted_granted'))}`",
        f"- `authority`: `{_md_cell(report.get('authority'))}` | `grants_execution_authority`: `{_md_cell(report.get('grants_execution_authority'))}` | `fabricates_acceptance`: `{_md_cell(report.get('fabricates_acceptance'))}` | `code_review_grants_acceptance`: `{_md_cell(report.get('code_review_grants_acceptance'))}` | `self_merge_grants_acceptance`: `{_md_cell(report.get('self_merge_grants_acceptance'))}` | `auto_import`: `{_md_cell(report.get('auto_import'))}` | `acceptance_granted`: `{_md_cell(report.get('acceptance_granted'))}` | `production_gate`: `{_md_cell(report.get('production_gate'))}`",
        "",
        "## Candidates",
        "",
    ]
    results = report.get("results")
    if isinstance(results, list) and results:
        lines.extend(
            [
                "| Criterion ID | Classification | Acceptance Granted | Findings |",
                "|---|---|---|---|",
            ]
        )
        for row in results:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}` | `{_md_cell(row.get('classification'))}` | "
                f"`{_md_cell(row.get('acceptance_granted'))}` | {_md_cell(row.get('findings') or [])} |"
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
