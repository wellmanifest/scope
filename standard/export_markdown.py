# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope export envelopes.

Kept separate so ``dsl-manifest.json``-pinned ``standard/reference.py`` stays
unmodified. Scans payloads for secrets, host paths, and Luhn PANs before
calling ``reference.validate_export`` without granting authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reference import ScopeError, validate_export
from return_receipt import _md_cell, _scan_payload, canonical_sha256


def _json_type_label(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return type(value).__name__


def render_scope_export_markdown(export_doc: Mapping[str, Any]) -> str:
    """Render a Scope export envelope as deterministic read-only Markdown."""
    sec_findings: list[str] = []
    _scan_payload(export_doc, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    try:
        validate_export(export_doc)
    except ScopeError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    data = export_doc["data"]
    data_sha256 = canonical_sha256(data)
    lines = [
        "# Scope Export Envelope",
        "",
        f"- `scope`: `{_md_cell(export_doc['scope'])}`",
        f"- `audience`: `{_md_cell(export_doc['audience'])}`",
        f"- `grant_id`: `{_md_cell(export_doc['grant_id'])}`",
        f"- `data_sha256`: `sha256:{data_sha256}`",
        f"- `field_count`: `{len(data)}`",
        "",
        "## Exported Data Keys",
        "",
    ]
    if data:
        lines.extend(["| Field | Value Type |", "| --- | --- |"])
        for field_name in sorted(data):
            lines.append(
                f"| `{_md_cell(field_name)}` | `{_json_type_label(data[field_name])}` |"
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
