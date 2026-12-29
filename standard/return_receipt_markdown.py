# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope return receipts.

Kept separate so ``dsl-manifest.json``-pinned files stay unmodified. Renders
``export_return_receipt(...)`` payloads without granting execution, import, or
acceptance authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from return_receipt import (
    RETURN_RECEIPT_SCHEMA,
    _is_digest,
    _md_cell,
    _scan_payload,
)

_ALLOWED_AUDIENCES = frozenset({"client", "contractor", "owner"})


def render_return_receipt_markdown(receipt: Mapping[str, Any]) -> str:
    """Render a Scope return receipt envelope as deterministic Markdown."""
    if not isinstance(receipt, Mapping) or receipt.get("schema") != RETURN_RECEIPT_SCHEMA:
        raise ValueError("invalid_return_receipt_schema")
    if (
        receipt.get("authority") is not False
        or receipt.get("auto_import") is not False
        or receipt.get("execution_allowed") is not False
        or receipt.get("production_gate") != "HOLD"
        or receipt.get("acceptance_granted") is True
    ):
        raise ValueError("hold_invariants_violated")

    export = receipt.get("export")
    if not isinstance(export, Mapping):
        raise ValueError("invalid_return_receipt_export")
    scope = export.get("scope")
    if not isinstance(scope, str) or not scope.strip():
        raise ValueError("invalid_return_receipt_scope")
    audience = export.get("audience")
    if audience not in _ALLOWED_AUDIENCES:
        raise ValueError("invalid_return_receipt_audience")

    provenance = receipt.get("provenance")
    if not isinstance(provenance, Mapping):
        raise ValueError("invalid_return_receipt_provenance")
    source_sha = provenance.get("source_sha256")
    exported_sha = provenance.get("exported_sha256")
    redaction_applied = provenance.get("redaction_applied")
    if not _is_digest(source_sha) or not _is_digest(exported_sha):
        raise ValueError("invalid_return_receipt_digest")
    if not isinstance(redaction_applied, bool):
        raise ValueError("invalid_return_receipt_redaction")

    sec_findings: list[str] = []
    _scan_payload(receipt, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# Scope Return Receipt",
        "",
        "## Export",
        "",
        f"- `scope`: `{_md_cell(scope)}`",
        f"- `audience`: `{_md_cell(audience)}`",
        "",
        "## Provenance",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `source_sha256` | `{_md_cell(source_sha)}` |",
        f"| `exported_sha256` | `{_md_cell(exported_sha)}` |",
        f"| `redaction_applied` | `{_md_cell(redaction_applied)}` |",
        "",
        "## Authority Boundaries",
        "",
        "- `authority`: `false`",
        "- `auto_import`: `false`",
        "- `execution_allowed`: `false`",
        "- `acceptance_granted`: `false`",
        "- `production_gate`: `HOLD`",
    ]
    return "\n".join(lines) + "\n"
