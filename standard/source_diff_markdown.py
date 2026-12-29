# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope 3-version source diffs.

Kept separate so ``dsl-manifest.json``-pinned files and ``standard/source_diff.py``
stay unmodified. Renders ``build_source_diff(...)`` payloads without granting
execution, import, or acceptance authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from return_receipt import _is_digest, _md_cell, _scan_payload
from source_diff import (
    DIFF_KEYS,
    SOURCE_DIFF_SCHEMA,
    VERSION_NAMES,
    _ALLOWED_STATUSES,
)

_ALLOWED_AUDIENCES = frozenset({"client", "contractor", "owner"})


def _require_str_list(doc: Mapping[str, Any], key: str) -> list[str]:
    val = doc.get(key)
    if isinstance(val, (str, bytes)) or not isinstance(val, (list, tuple)):
        raise ValueError(f"invalid_source_diff_{key}")
    items: list[str] = []
    for item in val:
        if not isinstance(item, str):
            raise ValueError(f"invalid_source_diff_{key}_item")
        items.append(item)
    return items


def render_source_diff_markdown(diff_doc: Mapping[str, Any]) -> str:
    """Render a Scope 3-version source diff envelope as deterministic Markdown."""
    if not isinstance(diff_doc, Mapping) or diff_doc.get("schema") != SOURCE_DIFF_SCHEMA:
        raise ValueError("invalid_source_diff_schema")
    if (
        diff_doc.get("authority") is not False
        or diff_doc.get("auto_import") is not False
        or diff_doc.get("execution_allowed") is not False
        or diff_doc.get("production_gate") != "HOLD"
        or diff_doc.get("acceptance_granted") is True
    ):
        raise ValueError("hold_invariants_violated")

    scope = diff_doc.get("scope")
    if not isinstance(scope, str) or not scope.strip():
        raise ValueError("invalid_source_diff_scope")
    audience = diff_doc.get("audience")
    if audience not in _ALLOWED_AUDIENCES:
        raise ValueError("invalid_source_diff_audience")
    status = diff_doc.get("status")
    if status not in _ALLOWED_STATUSES:
        raise ValueError("invalid_source_diff_status")
    changed = diff_doc.get("changed")
    if not isinstance(changed, bool):
        raise ValueError("invalid_source_diff_changed")

    available = _require_str_list(diff_doc, "available_versions")
    missing = _require_str_list(diff_doc, "missing_versions")
    incomplete = _require_str_list(diff_doc, "incomplete_versions")

    provenance = diff_doc.get("provenance")
    if not isinstance(provenance, Mapping):
        raise ValueError("invalid_source_diff_provenance")
    source_sha = provenance.get("source_sha256")
    exported_sha = provenance.get("exported_sha256")
    redaction_applied = provenance.get("redaction_applied")
    if not _is_digest(source_sha) or not _is_digest(exported_sha):
        raise ValueError("invalid_source_diff_digest")
    if not isinstance(redaction_applied, bool):
        raise ValueError("invalid_source_diff_redaction")

    diffs = diff_doc.get("diffs")
    if not isinstance(diffs, Mapping):
        raise ValueError("invalid_source_diff_diffs")

    sec_findings: list[str] = []
    _scan_payload(diff_doc, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# Scope 3-Version Source Diff",
        "",
        f"- `scope`: `{_md_cell(scope)}` | `audience`: `{_md_cell(audience)}`",
        f"- `status`: `{_md_cell(status)}` | `changed`: `{_md_cell(changed)}`",
        "",
        "## Versions",
        "",
        f"- `known`: {_md_cell(VERSION_NAMES)}",
        f"- `available`: {_md_cell(available)}",
        f"- `missing`: {_md_cell(missing)}",
        f"- `incomplete`: {_md_cell(incomplete)}",
        "",
        "## Provenance",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `source_sha256` | `{_md_cell(source_sha)}` |",
        f"| `exported_sha256` | `{_md_cell(exported_sha)}` |",
        f"| `redaction_applied` | `{_md_cell(redaction_applied)}` |",
        "",
        "## Diff Pairs",
        "",
        "| Pair | Status | Lines |",
        "| --- | --- | ---: |",
    ]
    for pair in DIFF_KEYS:
        raw_diff = diffs.get(pair)
        if isinstance(raw_diff, str):
            line_count = len(raw_diff.splitlines())
            lines.append(f"| `{pair}` | `present` | {line_count} |")
        else:
            lines.append(f"| `{pair}` | `absent` | 0 |")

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
