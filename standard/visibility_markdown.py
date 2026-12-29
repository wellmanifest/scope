# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope visibility policies.

Kept separate so ``dsl-manifest.json``-pinned ``standard/reference.py`` stays
unmodified. Validates visibility policies via ``reference.validate_visibility``
without granting execution, import, or acceptance authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reference import ScopeError, validate_visibility
from return_receipt import _md_cell, _scan_payload


def render_visibility_policy_markdown(visibility: Mapping[str, Any]) -> str:
    """Render a Scope visibility policy as deterministic read-only Markdown."""
    sec_findings: list[str] = []
    _scan_payload(visibility, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    try:
        validate_visibility(visibility)
    except ScopeError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    scope = visibility["scope"]
    fields = visibility["fields"]
    lines = [
        "# Scope Visibility Policy",
        "",
        f"- `scope`: `{_md_cell(scope)}`",
        f"- `field_count`: `{len(fields)}`",
        "",
        "## Field Audiences",
        "",
        "| Field | Audiences |",
        "| --- | --- |",
    ]
    for field_name in sorted(fields):
        audiences = fields[field_name]
        if audiences:
            rendered_aud = ", ".join(f"`{_md_cell(aud)}`" for aud in audiences)
        else:
            rendered_aud = "_owner-only_"
        lines.append(f"| `{_md_cell(field_name)}` | {rendered_aud} |")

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
