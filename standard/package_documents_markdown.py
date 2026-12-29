# SPDX-License-Identifier: Apache-2.0
"""Deterministic read-only Markdown renderer for Scope package document checks.

Standalone module so ``dsl-manifest.json``-pinned ``standard/package_documents.py``
remains unmodified. Renders ``check_package_documents(...)`` reports without
granting execution, import, or acceptance authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from return_receipt import _md_cell, _scan_payload

_COUNT_FIELDS = (
    "projects",
    "files",
    "excluded_files",
    "relative_links",
    "external_links_not_checked",
)
_STRING_LIST_FIELDS = ("missing_documents", "empty_documents")
_AUTHORITY_FLAGS = (
    "authority",
    "auto_import",
    "execution_allowed",
    "acceptance_granted",
)
_REQUIRED_KEYS = frozenset(
    {
        "ok",
        *_COUNT_FIELDS,
        *_STRING_LIST_FIELDS,
        "repeated_content",
        "broken_links",
    }
)


def _require_non_negative_int(report: Mapping[str, Any], field: str) -> int:
    value = report.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"invalid_count_{field}")
    return value


def _require_string_list(report: Mapping[str, Any], field: str) -> list[str]:
    value = report.get(field)
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError(f"invalid_list_{field}")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"invalid_item_{field}")
        items.append(item)
    return items


def _require_mapping_list(
    report: Mapping[str, Any], field: str, required_keys: tuple[str, ...]
) -> list[dict[str, str]]:
    value = report.get(field)
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError(f"invalid_list_{field}")
    items: list[dict[str, str]] = []
    for entry in value:
        if not isinstance(entry, Mapping):
            raise ValueError(f"invalid_item_{field}")
        normalized: dict[str, str] = {}
        for key in required_keys:
            raw = entry.get(key)
            if not isinstance(raw, str):
                raise ValueError(f"invalid_item_{field}_{key}")
            normalized[key] = raw
        items.append(normalized)
    return items


def render_package_documents_report_markdown(report: Mapping[str, Any]) -> str:
    """Render a ``check_package_documents`` report as deterministic Markdown."""
    if not isinstance(report, Mapping):
        raise ValueError("invalid_package_documents_report")

    for flag in _AUTHORITY_FLAGS:
        if flag in report and report.get(flag) is True:
            raise ValueError("hold_invariants_violated")
    if "production_gate" in report and report.get("production_gate") != "HOLD":
        raise ValueError("hold_invariants_violated")

    missing_keys = sorted(_REQUIRED_KEYS - set(report.keys()))
    if missing_keys:
        raise ValueError(f"missing_report_keys:{','.join(missing_keys)}")

    ok_value = report.get("ok")
    if not isinstance(ok_value, bool):
        raise ValueError("invalid_ok_flag")

    counts = {field: _require_non_negative_int(report, field) for field in _COUNT_FIELDS}
    missing_documents = _require_string_list(report, "missing_documents")
    empty_documents = _require_string_list(report, "empty_documents")
    repeated_content = _require_mapping_list(
        report, "repeated_content", ("file", "canonical")
    )
    broken_links = _require_mapping_list(
        report, "broken_links", ("file", "target", "problem")
    )

    expected_ok = not any(
        (missing_documents, empty_documents, repeated_content, broken_links)
    )
    if ok_value is not expected_ok:
        raise ValueError("package_documents_ok_mismatch")

    sec_findings: list[str] = []
    _scan_payload(report, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    status = "PASS" if ok_value else "FAIL"
    lines = [
        "# Scope Package Documents Check",
        "",
        f"- `status`: `{status}` | `ok`: `{_md_cell(ok_value)}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| `projects` | {counts['projects']} |",
        f"| `files` | {counts['files']} |",
        f"| `excluded_files` | {counts['excluded_files']} |",
        f"| `relative_links` | {counts['relative_links']} |",
        f"| `external_links_not_checked` | {counts['external_links_not_checked']} |",
        f"| `missing_documents` | {len(missing_documents)} |",
        f"| `empty_documents` | {len(empty_documents)} |",
        f"| `repeated_content` | {len(repeated_content)} |",
        f"| `broken_links` | {len(broken_links)} |",
        "",
        "## Missing Documents",
        "",
    ]

    if missing_documents:
        for item in missing_documents:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    lines.extend(["", "## Empty Documents", ""])
    if empty_documents:
        for item in empty_documents:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    lines.extend(["", "## Repeated Content", ""])
    if repeated_content:
        lines.extend(["| File | Canonical |", "| --- | --- |"])
        for entry in repeated_content:
            lines.append(
                f"| `{_md_cell(entry['file'])}` | `{_md_cell(entry['canonical'])}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Broken Links", ""])
    if broken_links:
        lines.extend(["| File | Target | Problem |", "| --- | --- | --- |"])
        for entry in broken_links:
            lines.append(
                f"| `{_md_cell(entry['file'])}` | `{_md_cell(entry['target'])}` | `{_md_cell(entry['problem'])}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `authority`: `false`",
            "- `auto_import`: `false`",
            "- `execution_allowed`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    return "\n".join(lines) + "\n"
