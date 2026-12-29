# SPDX-License-Identifier: Apache-2.0
"""Deterministic read-only Markdown renderer for Scope criterion_readback envelopes.

Standalone module so ``dsl-manifest.json``-pinned ``standard/criterion_readback.py``
stays unmodified. Renders ``readback_envelope(...)`` or ``Result``-shaped dicts
without granting verification, closure, import, or execution authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from return_receipt import _md_cell, _scan_payload

_ALLOWED_STATES = frozenset({"VERIFIED", "FAILED", "UNKNOWN"})
_AUTHORITY_FLAGS = (
    "authority",
    "auto_import",
    "execution_allowed",
    "acceptance_granted",
)


def render_criterion_readback_envelope_markdown(envelope: Mapping[str, Any]) -> str:
    """Render a Scope criterion readback envelope as deterministic Markdown."""
    if not isinstance(envelope, Mapping):
        raise ValueError("invalid_criterion_readback_envelope")

    for flag in _AUTHORITY_FLAGS:
        if flag in envelope and envelope.get(flag) is True:
            raise ValueError("hold_invariants_violated")
    if "production_gate" in envelope and envelope.get("production_gate") != "HOLD":
        raise ValueError("hold_invariants_violated")

    state = envelope.get("state")
    if not isinstance(state, str) or state not in _ALLOWED_STATES:
        raise ValueError("invalid_criterion_readback_state")

    reason = envelope.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("invalid_criterion_readback_reason")

    items = envelope.get("items")
    if isinstance(items, (str, bytes)) or not isinstance(items, (list, tuple)):
        raise ValueError("invalid_criterion_readback_items")

    expires_at = envelope.get("expires_at")
    if expires_at is not None and (not isinstance(expires_at, str) or not expires_at.strip()):
        raise ValueError("invalid_criterion_readback_expires_at")

    sec_findings: list[str] = []
    _scan_payload(envelope, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# Scope Criterion Readback",
        "",
        f"- `state`: `{_md_cell(state)}` | `reason`: `{_md_cell(reason)}`",
    ]
    if expires_at is not None:
        lines.append(f"- `expires_at`: `{_md_cell(expires_at)}`")

    lines.extend(["", "## Items", ""])
    if items:
        for item in items:
            lines.append(f"- `{_md_cell(item)}`")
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
