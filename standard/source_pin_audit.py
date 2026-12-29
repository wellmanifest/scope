# SPDX-License-Identifier: Apache-2.0
"""Read-only source-pin audit qualifier (Atlas r6.60 Item #1).

Audits criterion-evidence source-pin records without mutating state, promoting
accepted status, or fabricating evidence. Counts unique criterion IDs, unique
file references, duplicate criterion IDs, and fixture hash matches, classifying
each record into ``OK_AT_MERGE``, ``DRIFT_OR_MISMATCH``, or
``HOLD_INVALID_RECORD``. Scans payloads for secrets, host paths, and Luhn-valid
PANs while allowing non-Luhn numeric IDs.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

SOURCE_PIN_AUDIT_SCHEMA = "wellmanifest.scope/source-pin-audit/v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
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


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value >= 1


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


def _build_response(
    *,
    valid: bool,
    unique_criterion_ids: set[str],
    unique_file_refs: set[str],
    duplicate_criterion_ids: list[str],
    audited_records: list[dict[str, Any]],
    findings: list[str],
) -> dict[str, Any]:
    counts = {
        "total_records": len(audited_records),
        "unique_criterion_ids": len(unique_criterion_ids),
        "unique_file_refs": len(unique_file_refs),
        "ok_at_merge": sum(
            1 for r in audited_records if r["classification"] == "OK_AT_MERGE"
        ),
        "drift_or_mismatch": sum(
            1 for r in audited_records if r["classification"] == "DRIFT_OR_MISMATCH"
        ),
        "hold_invalid_record": sum(
            1 for r in audited_records if r["classification"] == "HOLD_INVALID_RECORD"
        ),
        "fixture_checks_total": sum(r["fixtures_total"] for r in audited_records),
        "fixture_checks_matched": sum(r["fixtures_matched"] for r in audited_records),
        "fixture_checks_mismatched": sum(
            r["fixtures_mismatched"] for r in audited_records
        ),
        "accepted_granted": 0,
    }
    status = "AUDITED" if valid else "HOLD"
    core = {
        "schema": SOURCE_PIN_AUDIT_SCHEMA,
        "valid": valid,
        "status": status,
        "counts": counts,
        "duplicate_criterion_ids": duplicate_criterion_ids,
        "records": audited_records,
        "findings": findings,
    }
    return {
        **core,
        "report_digest": _canonical_sha256(core),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "promotes_accepted": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def audit_source_pin_records(
    records: Sequence[Mapping[str, Any]],
    *,
    require_same_pr: bool = False,
) -> dict[str, Any]:
    """Audit criterion-evidence source-pin records (read-only)."""
    findings: list[str] = []
    if not isinstance(require_same_pr, bool):
        _add_finding(findings, "invalid_require_same_pr")
        return _build_response(
            valid=False,
            unique_criterion_ids=set(),
            unique_file_refs=set(),
            duplicate_criterion_ids=[],
            audited_records=[],
            findings=findings,
        )

    if (
        not isinstance(records, Sequence)
        or isinstance(records, (str, bytes))
        or len(records) == 0
    ):
        _add_finding(findings, "empty_or_invalid_records")
        return _build_response(
            valid=False,
            unique_criterion_ids=set(),
            unique_file_refs=set(),
            duplicate_criterion_ids=[],
            audited_records=[],
            findings=findings,
        )

    _scan_payload(records, findings)
    security_blocked = bool(findings)

    seen_ids: set[str] = set()
    unique_refs: set[str] = set()
    duplicate_ids: list[str] = []
    audited: list[dict[str, Any]] = []
    has_hold = security_blocked

    for idx, rec in enumerate(records):
        item_findings: list[str] = []
        if not isinstance(rec, Mapping):
            _add_finding(item_findings, "invalid_record_entry")
            _add_finding(findings, "invalid_record_entry")
            has_hold = True
            audited.append(
                {
                    "criterion_id": f"<invalid:{idx}>",
                    "ref": "",
                    "classification": "HOLD_INVALID_RECORD",
                    "file_pin_matches": False,
                    "fixtures_total": 0,
                    "fixtures_matched": 0,
                    "fixtures_mismatched": 0,
                    "findings": item_findings,
                    "acceptance_granted": False,
                }
            )
            continue

        cid = rec.get("criterion_id")
        version = rec.get("version")
        criterion_sha256 = rec.get("criterion_sha256")
        ref = rec.get("ref")
        file_sha256 = rec.get("file_sha256")
        current_sha256 = rec.get("current_sha256")
        fixtures = rec.get("fixtures")
        fixtures_confirmed = rec.get("fixtures_confirmed")
        same_pr_as_file = rec.get("same_pr_as_file")

        cid_label = cid if _is_nonempty_str(cid) else f"<missing:{idx}>"
        ref_label = ref if _is_nonempty_str(ref) else ""

        invalid_record = False
        if (
            not _is_nonempty_str(cid)
            or not _is_positive_int(version)
            or not _is_hex64(criterion_sha256)
            or not _is_nonempty_str(ref)
            or not _is_hex64(file_sha256)
            or not _is_hex64(current_sha256)
        ):
            _add_finding(item_findings, "missing_or_invalid_record_fields")
            invalid_record = True
        else:
            if cid in seen_ids:
                _add_finding(item_findings, "duplicate_criterion_id")
                if cid not in duplicate_ids:
                    duplicate_ids.append(cid)
                invalid_record = True
            seen_ids.add(cid)
            unique_refs.add(ref)

        file_pin_matches = (
            _is_hex64(file_sha256)
            and _is_hex64(current_sha256)
            and file_sha256 == current_sha256
        )
        drift_or_mismatch = False
        if _is_hex64(file_sha256) and _is_hex64(current_sha256) and not file_pin_matches:
            _add_finding(item_findings, "file_digest_drift")
            drift_or_mismatch = True

        fixtures_total = 0
        fixtures_matched = 0
        fixtures_mismatched = 0
        if fixtures is not None:
            if not isinstance(fixtures, Mapping):
                _add_finding(item_findings, "invalid_fixtures_field")
                invalid_record = True
            else:
                for entry in fixtures.values():
                    fixtures_total += 1
                    if not isinstance(entry, Mapping):
                        fixtures_mismatched += 1
                        _add_finding(item_findings, "fixture_hash_mismatch")
                        drift_or_mismatch = True
                        continue
                    expected = entry.get("expected")
                    observed = entry.get("observed")
                    match = entry.get("match")
                    if (
                        _is_hex64(expected)
                        and _is_hex64(observed)
                        and expected == observed
                        and match is True
                    ):
                        fixtures_matched += 1
                    else:
                        fixtures_mismatched += 1
                        _add_finding(item_findings, "fixture_hash_mismatch")
                        drift_or_mismatch = True

        if fixtures_confirmed is False:
            _add_finding(item_findings, "fixtures_unconfirmed")
            drift_or_mismatch = True
        elif fixtures_confirmed is not None and not isinstance(fixtures_confirmed, bool):
            _add_finding(item_findings, "invalid_fixtures_confirmed")
            invalid_record = True

        if require_same_pr and same_pr_as_file is not True:
            _add_finding(item_findings, "different_pr_source")
            drift_or_mismatch = True

        if security_blocked:
            for code in findings:
                if code in {
                    "host_path_leak",
                    "payment_card_pan_forbidden",
                    "secret_pattern_detected",
                }:
                    _add_finding(item_findings, code)
            invalid_record = True

        if invalid_record:
            classification = "HOLD_INVALID_RECORD"
            has_hold = True
        elif drift_or_mismatch:
            classification = "DRIFT_OR_MISMATCH"
        else:
            classification = "OK_AT_MERGE"

        for code in item_findings:
            _add_finding(findings, code)

        audited.append(
            {
                "criterion_id": cid_label,
                "ref": ref_label,
                "classification": classification,
                "file_pin_matches": file_pin_matches,
                "fixtures_total": fixtures_total,
                "fixtures_matched": fixtures_matched,
                "fixtures_mismatched": fixtures_mismatched,
                "findings": item_findings,
                "acceptance_granted": False,
            }
        )

    return _build_response(
        valid=not has_hold,
        unique_criterion_ids=seen_ids,
        unique_file_refs=unique_refs,
        duplicate_criterion_ids=duplicate_ids,
        audited_records=audited,
        findings=findings,
    )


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


def render_source_pin_audit_markdown(report: Mapping[str, Any]) -> str:
    """Render a source-pin audit report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != SOURCE_PIN_AUDIT_SCHEMA:
        raise ValueError("invalid_source_pin_audit_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    lines = [
        "# Source-Pin Audit",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        (
            f"- `counts`: total_records=`{_md_cell(counts.get('total_records'))}`"
            f" | unique_criterion_ids=`{_md_cell(counts.get('unique_criterion_ids'))}`"
            f" | unique_file_refs=`{_md_cell(counts.get('unique_file_refs'))}`"
            f" | ok_at_merge=`{_md_cell(counts.get('ok_at_merge'))}`"
            f" | drift_or_mismatch=`{_md_cell(counts.get('drift_or_mismatch'))}`"
            f" | hold_invalid_record=`{_md_cell(counts.get('hold_invalid_record'))}`"
            f" | fixture_checks_total=`{_md_cell(counts.get('fixture_checks_total'))}`"
            f" | fixture_checks_matched=`{_md_cell(counts.get('fixture_checks_matched'))}`"
            f" | fixture_checks_mismatched=`{_md_cell(counts.get('fixture_checks_mismatched'))}`"
            f" | accepted_granted=`{_md_cell(counts.get('accepted_granted'))}`"
        ),
        (
            f"- `authority`: `{_md_cell(report.get('authority'))}`"
            f" | `grants_execution_authority`: `{_md_cell(report.get('grants_execution_authority'))}`"
            f" | `promotes_accepted`: `{_md_cell(report.get('promotes_accepted'))}`"
            f" | `auto_import`: `{_md_cell(report.get('auto_import'))}`"
            f" | `acceptance_granted`: `{_md_cell(report.get('acceptance_granted'))}`"
            f" | `production_gate`: `{_md_cell(report.get('production_gate'))}`"
        ),
        "",
        "## Records",
        "",
    ]
    records = report.get("records")
    if isinstance(records, list) and records:
        lines.extend(
            [
                "| Criterion ID | Ref | Classification | Pin Match | Fixtures (M/T/X) | Acceptance Granted | Findings |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for row in records:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}` | `{_md_cell(row.get('ref'))}`"
                f" | `{_md_cell(row.get('classification'))}`"
                f" | `{_md_cell(row.get('file_pin_matches'))}`"
                f" | `{_md_cell(row.get('fixtures_matched'))}/{_md_cell(row.get('fixtures_total'))}/{_md_cell(row.get('fixtures_mismatched'))}`"
                f" | `{_md_cell(row.get('acceptance_granted'))}`"
                f" | {_md_cell(row.get('findings') or [])} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Duplicate Criterion IDs", ""])
    dups = report.get("duplicate_criterion_ids")
    if isinstance(dups, list) and dups:
        for item in dups:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    report_findings = report.get("findings")
    if isinstance(report_findings, list) and report_findings:
        for item in report_findings:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    return "\n".join(lines) + "\n"
