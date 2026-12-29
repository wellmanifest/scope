# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope export visibility checks.

Kept separate so ``dsl-manifest.json``-pinned ``standard/reference.py`` stays
unmodified. Scans both inputs for secrets, host paths, and Luhn PANs before
calling ``reference.check_export`` without granting authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reference import ScopeError, check_export
from return_receipt import _md_cell, _scan_payload, canonical_sha256


def render_export_check_markdown(
    export_doc: Mapping[str, Any],
    visibility: Mapping[str, Any],
) -> str:
    """Verify export visibility and render deterministic read-only Markdown."""
    sec_findings: list[str] = []
    _scan_payload(export_doc, sec_findings)
    _scan_payload(visibility, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    try:
        check_export(export_doc, visibility)
    except ScopeError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    data = export_doc["data"]
    data_sha256 = canonical_sha256(data)
    visibility_sha256 = canonical_sha256(visibility)
    lines = [
        "# Scope Export Visibility Check",
        "",
        "- `status`: `PASS`",
        f"- `scope`: `{_md_cell(export_doc['scope'])}`",
        f"- `audience`: `{_md_cell(export_doc['audience'])}`",
        f"- `grant_id`: `{_md_cell(export_doc['grant_id'])}`",
        f"- `data_sha256`: `sha256:{data_sha256}`",
        f"- `visibility_sha256`: `sha256:{visibility_sha256}`",
        f"- `checked_field_count`: `{len(data)}`",
        "",
        "## Permitted Exported Fields",
        "",
    ]
    if data:
        for field_name in sorted(data):
            lines.append(f"- `{_md_cell(field_name)}`")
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
