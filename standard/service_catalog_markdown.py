# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope service catalogs.

Kept separate so ``dsl-manifest.json``-pinned ``standard/reference.py`` stays
unmodified. Scans payloads for secrets, host paths, and Luhn PANs before
calling ``reference.validate_service_catalog`` without granting authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reference import ScopeError, validate_service_catalog
from return_receipt import _md_cell, _scan_payload, canonical_sha256


def render_service_catalog_markdown(catalog: Mapping[str, Any]) -> str:
    """Validate and render a Scope service catalog as deterministic Markdown."""
    sec_findings: list[str] = []
    _scan_payload(catalog, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    try:
        validate_service_catalog(catalog)
    except ScopeError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    services = catalog["services"]
    catalog_sha256 = canonical_sha256(catalog)
    refs = sorted(str(item["reference"]) for item in services)
    lines = [
        "# Scope Service Catalog",
        "",
        f"- `schema`: `{_md_cell(catalog['schema'])}`",
        f"- `catalog_sha256`: `sha256:{catalog_sha256}`",
        f"- `service_count`: `{len(refs)}`",
        "",
        "## Services",
        "",
    ]
    if refs:
        lines.extend(["| Reference |", "| --- |"])
        for ref in refs:
            lines.append(f"| `{_md_cell(ref)}` |")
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
