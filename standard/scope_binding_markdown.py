# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for Scope binding records.

Kept separate so ``dsl-manifest.json``-pinned ``standard/reference.py`` stays
unmodified. Scans payloads for secrets, host paths, and Luhn PANs before
calling ``reference.validate_scope_binding`` without granting authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reference import ScopeError, validate_scope_binding
from return_receipt import _md_cell, _scan_payload, canonical_sha256


def render_scope_binding_markdown(binding: Mapping[str, Any]) -> str:
    """Validate and render a Scope binding record as deterministic Markdown."""
    sec_findings: list[str] = []
    _scan_payload(binding, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    try:
        validate_scope_binding(binding)
    except ScopeError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    binding_sha256 = canonical_sha256(binding)
    runtime = binding["runtime"]
    delivery = binding["delivery"]
    consumer = binding.get("consumer")
    identity = binding.get("identity")

    lines = [
        "# Scope Binding Record",
        "",
        f"- `scope`: `{_md_cell(binding['scope'])}`",
        f"- `binding_sha256`: `sha256:{binding_sha256}`",
        "",
        "## Bound Sections",
        "",
        "| Section | Scope | Detail |",
        "| --- | --- | --- |",
        f"| `custody` | `{_md_cell(binding['custody'].get('scope'))}` | `-` |",
        f"| `runtime` | `{_md_cell(runtime.get('scope'))}` | `{_md_cell(runtime.get('device_ref') or runtime.get('vm_id'))}` |",
        f"| `delivery` | `{_md_cell(delivery.get('scope'))}` | `{_md_cell(delivery.get('service_ref'))}` |",
    ]
    if isinstance(consumer, Mapping):
        lines.append(f"| `consumer` | `{_md_cell(consumer.get('scope'))}` | `-` |")
    if isinstance(identity, Mapping):
        lines.append(
            f"| `identity` | `-` | `{_md_cell(identity.get('sub'))}` |"
        )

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
