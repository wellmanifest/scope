# SPDX-License-Identifier: Apache-2.0
"""Read-only bounded domain catalog split qualifier (Atlas r6.62 B5).

Qualifies deterministic splits of DockURI manifests into bounded semantic domain
groups respecting the strict ApiFit/CoTutorial <= 64 operations-per-group cap
without bypassing the cap, creating a new resolver, or granting execution or
acceptance authority. Scans all inputs for secrets, host paths, and Luhn-valid
PANs while allowing non-Luhn numeric identifiers.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

DOMAIN_CATALOG_SPLIT_SCHEMA = "wellmanifest.scope/domain-catalog-split-qualification/v1"
HARD_MAX_OPERATIONS_PER_GROUP = 64
HARD_MAX_GROUP_BYTES = 1_048_576
ALLOWED_READ_ONLY_EFFECTS = frozenset({"pure", "read"})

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


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _canonical_sha256(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_seq(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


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
    elif _is_seq(value):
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


def _normalize_effects(raw_effects: Any) -> list[str] | None:
    if not _is_seq(raw_effects) or len(raw_effects) == 0:
        return None
    if not all(_is_nonempty_str(eff) for eff in raw_effects):
        return None
    return sorted(set(raw_effects))


def _canonical_operation_digest(
    *,
    schema: str,
    app: str,
    op: Mapping[str, Any],
    normalized_effects: list[str],
) -> str:
    payload = {
        "schema": schema,
        "app": app,
        "id": op.get("id"),
        "name": op.get("name"),
        "uri": op.get("uri"),
        "runtimeRef": op.get("runtimeRef"),
        "effects": normalized_effects,
        "inputSchema": op.get("inputSchema"),
        "outputSchema": op.get("outputSchema"),
    }
    return _canonical_sha256(payload)


def _build_response(
    *,
    valid: bool,
    groups: list[dict[str, Any]],
    missing_uris: list[str],
    duplicate_uris: list[str],
    findings: list[str],
    source_manifests_count: int,
    source_operations_count: int,
    grouped_operations_count: int,
    unique_grouped_uris_count: int,
    metadata_drifts: int,
    intra_group_bare_id_collisions: int,
    groups_over_cap: int,
    max_group_operations: int,
    max_group_bytes_observed: int,
) -> dict[str, Any]:
    sorted_findings = sorted(set(findings))
    sorted_missing = sorted(set(missing_uris))
    sorted_duplicates = sorted(set(duplicate_uris))
    counts = {
        "source_manifests": source_manifests_count,
        "source_operations": source_operations_count,
        "domain_groups": len(groups),
        "grouped_operations": grouped_operations_count,
        "unique_grouped_uris": unique_grouped_uris_count,
        "missing_uris": len(sorted_missing),
        "duplicate_uris": len(sorted_duplicates),
        "metadata_drifts": metadata_drifts,
        "intra_group_bare_id_collisions": intra_group_bare_id_collisions,
        "groups_over_cap": groups_over_cap,
        "max_group_operations": max_group_operations,
        "max_group_bytes_observed": max_group_bytes_observed,
    }
    effective_valid = bool(valid) and not sorted_findings
    status = "QUALIFIED" if effective_valid else "HOLD"
    core = {
        "schema": DOMAIN_CATALOG_SPLIT_SCHEMA,
        "valid": effective_valid,
        "status": status,
        "counts": counts,
        "groups": groups,
        "missing_uris": sorted_missing,
        "duplicate_uris": sorted_duplicates,
        "findings": sorted_findings,
    }
    return {
        **core,
        "report_digest": _canonical_sha256(core),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "cap_bypassed": False,
        "new_resolver_created": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _normalize_groups(
    domain_groups: Any,
    findings: list[str],
) -> list[tuple[str, Any, list[Any]]]:
    entries: list[tuple[str, Any, list[Any]]] = []
    seen_group_ids: set[str] = set()

    if isinstance(domain_groups, Mapping):
        if len(domain_groups) == 0:
            _add_finding(findings, "empty_or_invalid_domain_groups")
            return []
        for raw_gid, raw_val in domain_groups.items():
            if not _is_nonempty_str(raw_gid):
                _add_finding(findings, "invalid_group_id")
                continue
            gid = raw_gid.strip()
            if gid in seen_group_ids:
                _add_finding(findings, "duplicate_group_id")
                continue
            seen_group_ids.add(gid)
            if isinstance(raw_val, Mapping):
                ops = raw_val.get("operations")
                if not _is_seq(ops):
                    _add_finding(findings, "invalid_group_operations")
                    ops_list: list[Any] = []
                else:
                    ops_list = list(ops)
                payload: Any = raw_val
            elif _is_seq(raw_val):
                ops_list = list(raw_val)
                payload = {"group_id": gid, "operations": ops_list}
            else:
                _add_finding(findings, "invalid_group_operations")
                ops_list = []
                payload = {"group_id": gid, "operations": []}
            if len(ops_list) == 0:
                _add_finding(findings, "empty_domain_group")
            entries.append((gid, payload, ops_list))
    elif _is_seq(domain_groups):
        if len(domain_groups) == 0:
            _add_finding(findings, "empty_or_invalid_domain_groups")
            return []
        for item in domain_groups:
            if not isinstance(item, Mapping):
                _add_finding(findings, "invalid_domain_group_entry")
                continue
            raw_gid = item.get("group_id")
            if not _is_nonempty_str(raw_gid):
                _add_finding(findings, "invalid_group_id")
                continue
            gid = raw_gid.strip()
            if gid in seen_group_ids:
                _add_finding(findings, "duplicate_group_id")
                continue
            seen_group_ids.add(gid)
            ops = item.get("operations")
            if not _is_seq(ops):
                _add_finding(findings, "invalid_group_operations")
                ops_list = []
            else:
                ops_list = list(ops)
            if len(ops_list) == 0:
                _add_finding(findings, "empty_domain_group")
            entries.append((gid, item, ops_list))
    else:
        _add_finding(findings, "empty_or_invalid_domain_groups")
        return []

    entries.sort(key=lambda entry: entry[0])
    return entries


def qualify_bounded_domain_catalog_split(
    manifests: Sequence[Mapping[str, Any]],
    domain_groups: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    max_operations_per_group: int = HARD_MAX_OPERATIONS_PER_GROUP,
    max_group_bytes: int = HARD_MAX_GROUP_BYTES,
) -> dict[str, Any]:
    """Qualify a bounded semantic domain split of DockURI manifests (read-only)."""
    findings: list[str] = []

    _scan_payload(manifests, findings)
    _scan_payload(domain_groups, findings)

    effective_op_cap: int | None
    if type(max_operations_per_group) is not int or max_operations_per_group < 1:
        _add_finding(findings, "invalid_operation_cap")
        effective_op_cap = None
    elif max_operations_per_group > HARD_MAX_OPERATIONS_PER_GROUP:
        _add_finding(findings, "cap_override_forbidden")
        effective_op_cap = HARD_MAX_OPERATIONS_PER_GROUP
    else:
        effective_op_cap = max_operations_per_group

    effective_byte_cap: int | None
    if type(max_group_bytes) is not int or max_group_bytes < 1:
        _add_finding(findings, "invalid_group_byte_limit")
        effective_byte_cap = None
    elif max_group_bytes > HARD_MAX_GROUP_BYTES:
        _add_finding(findings, "byte_cap_override_forbidden")
        effective_byte_cap = HARD_MAX_GROUP_BYTES
    else:
        effective_byte_cap = max_group_bytes

    source_ops: dict[str, dict[str, Any]] = {}
    source_manifests_count = 0

    if not _is_seq(manifests) or len(manifests) == 0:
        _add_finding(findings, "empty_or_invalid_manifests")
    else:
        for manifest in manifests:
            if not isinstance(manifest, Mapping):
                _add_finding(findings, "invalid_manifest_entry")
                continue
            source_manifests_count += 1
            m_schema = manifest.get("schema")
            m_app = manifest.get("app")
            m_grants = manifest.get("grants_execution_authority")
            m_ops = manifest.get("operations")
            if not _is_nonempty_str(m_schema) or not _is_nonempty_str(m_app):
                _add_finding(findings, "invalid_manifest_metadata")
                continue
            if m_grants is not False:
                _add_finding(findings, "manifest_grants_execution_authority")
            if not _is_seq(m_ops) or len(m_ops) == 0:
                _add_finding(findings, "empty_or_invalid_manifest_operations")
                continue
            for op in m_ops:
                if not isinstance(op, Mapping):
                    _add_finding(findings, "invalid_source_operation")
                    continue
                op_id = op.get("id")
                op_uri = op.get("uri")
                op_ref = op.get("runtimeRef")
                norm_effects = _normalize_effects(op.get("effects"))
                if (
                    not _is_nonempty_str(op_id)
                    or not _is_nonempty_str(op_uri)
                    or not _is_nonempty_str(op_ref)
                    or norm_effects is None
                ):
                    _add_finding(findings, "invalid_source_operation")
                    continue
                if not set(norm_effects).issubset(ALLOWED_READ_ONLY_EFFECTS):
                    _add_finding(findings, "non_read_only_effect")
                if op_uri in source_ops:
                    _add_finding(findings, "duplicate_source_uri")
                    continue
                digest = _canonical_operation_digest(
                    schema=m_schema,
                    app=m_app,
                    op=op,
                    normalized_effects=norm_effects,
                )
                source_ops[op_uri] = {
                    "schema": m_schema,
                    "app": m_app,
                    "id": op_id,
                    "name": op.get("name"),
                    "uri": op_uri,
                    "runtimeRef": op_ref,
                    "effects": norm_effects,
                    "inputSchema": op.get("inputSchema"),
                    "outputSchema": op.get("outputSchema"),
                    "operation_digest": digest,
                }

    normalized_groups = _normalize_groups(domain_groups, findings)

    seen_grouped_uris: set[str] = set()
    duplicate_uris: list[str] = []
    grouped_operations_count = 0
    metadata_drifts = 0
    intra_group_bare_id_collisions = 0
    groups_over_cap = 0
    max_group_operations = 0
    max_group_bytes_observed = 0
    group_summaries: list[dict[str, Any]] = []

    for gid, payload, ops_list in normalized_groups:
        group_findings: list[str] = []
        op_count = len(ops_list)
        grouped_operations_count += op_count
        if op_count > max_group_operations:
            max_group_operations = op_count

        within_op_cap = (
            effective_op_cap is not None and op_count <= effective_op_cap
        )
        if effective_op_cap is not None and op_count > effective_op_cap:
            _add_finding(group_findings, "group_exceeds_operation_cap")
            _add_finding(findings, "group_exceeds_operation_cap")
            groups_over_cap += 1

        try:
            encoded_bytes = len(_canonical_json_bytes(payload))
        except (TypeError, ValueError):
            _add_finding(group_findings, "non_canonical_group_payload")
            _add_finding(findings, "non_canonical_group_payload")
            encoded_bytes = 0
        if encoded_bytes > max_group_bytes_observed:
            max_group_bytes_observed = encoded_bytes

        within_byte_cap = (
            effective_byte_cap is not None
            and encoded_bytes <= effective_byte_cap
            and "non_canonical_group_payload" not in group_findings
        )
        if effective_byte_cap is not None and encoded_bytes > effective_byte_cap:
            _add_finding(group_findings, "group_exceeds_byte_cap")
            _add_finding(findings, "group_exceeds_byte_cap")

        if op_count == 0:
            _add_finding(group_findings, "empty_domain_group")

        bare_id_to_uris: dict[str, set[str]] = {}
        group_uri_digests: dict[str, str] = {}

        for raw_op in ops_list:
            if not isinstance(raw_op, Mapping):
                _add_finding(group_findings, "invalid_grouped_operation")
                _add_finding(findings, "invalid_grouped_operation")
                continue

            uri = raw_op.get("uri")
            if not _is_nonempty_str(uri):
                _add_finding(group_findings, "invalid_grouped_operation")
                _add_finding(findings, "invalid_grouped_operation")
                continue

            if uri in seen_grouped_uris:
                if uri not in duplicate_uris:
                    duplicate_uris.append(uri)
                _add_finding(group_findings, "duplicate_operation_uri")
                _add_finding(findings, "duplicate_operation_uri")
            else:
                seen_grouped_uris.add(uri)

            if "effects" in raw_op:
                g_effects = _normalize_effects(raw_op.get("effects"))
                if g_effects is None:
                    _add_finding(group_findings, "invalid_grouped_operation")
                    _add_finding(findings, "invalid_grouped_operation")
                elif not set(g_effects).issubset(ALLOWED_READ_ONLY_EFFECTS):
                    _add_finding(group_findings, "non_read_only_effect")
                    _add_finding(findings, "non_read_only_effect")
            else:
                g_effects = None

            src = source_ops.get(uri)
            if src is None:
                _add_finding(group_findings, "unknown_operation_uri")
                _add_finding(findings, "unknown_operation_uri")
                continue

            bare_id = raw_op.get("id", src["id"])
            if _is_nonempty_str(bare_id):
                bare_id_to_uris.setdefault(bare_id, set()).add(uri)

            drifted = False
            for field in ("schema", "app", "id", "name", "runtimeRef"):
                if field in raw_op and raw_op.get(field) != src[field]:
                    drifted = True
            if "effects" in raw_op and g_effects != src["effects"]:
                drifted = True
            if "inputSchema" in raw_op and raw_op.get("inputSchema") != src["inputSchema"]:
                drifted = True
            if "outputSchema" in raw_op and raw_op.get("outputSchema") != src["outputSchema"]:
                drifted = True
            if (
                "operation_digest" in raw_op
                and raw_op.get("operation_digest") != src["operation_digest"]
            ):
                drifted = True

            if drifted:
                metadata_drifts += 1
                _add_finding(group_findings, "operation_metadata_drift")
                _add_finding(findings, "operation_metadata_drift")

            group_uri_digests[uri] = src["operation_digest"]

        for uris_for_id in bare_id_to_uris.values():
            if len(uris_for_id) > 1:
                intra_group_bare_id_collisions += 1
                _add_finding(group_findings, "bare_id_collision")
                _add_finding(findings, "bare_id_collision")

        group_status = "PASS" if (within_op_cap and within_byte_cap and not group_findings) else "HOLD"
        group_summaries.append(
            {
                "group_id": gid,
                "operation_count": op_count,
                "within_operation_cap": within_op_cap,
                "encoded_bytes": encoded_bytes,
                "within_byte_cap": within_byte_cap,
                "uri_digests_sha256": _canonical_sha256(group_uri_digests),
                "status": group_status,
            }
        )

    missing_uris = sorted(set(source_ops.keys()) - seen_grouped_uris)
    if missing_uris:
        _add_finding(findings, "missing_operation_uri")

    return _build_response(
        valid=not findings,
        groups=group_summaries,
        missing_uris=missing_uris,
        duplicate_uris=duplicate_uris,
        findings=findings,
        source_manifests_count=source_manifests_count,
        source_operations_count=len(source_ops),
        grouped_operations_count=grouped_operations_count,
        unique_grouped_uris_count=len(seen_grouped_uris),
        metadata_drifts=metadata_drifts,
        intra_group_bare_id_collisions=intra_group_bare_id_collisions,
        groups_over_cap=groups_over_cap,
        max_group_operations=max_group_operations,
        max_group_bytes_observed=max_group_bytes_observed,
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


def render_domain_catalog_split_markdown(report: Mapping[str, Any]) -> str:
    """Render a bounded domain catalog split report as deterministic Markdown."""
    if (
        not isinstance(report, Mapping)
        or report.get("schema") != DOMAIN_CATALOG_SPLIT_SCHEMA
    ):
        raise ValueError("invalid_domain_catalog_split_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    lines = [
        "# Bounded Domain Catalog Split Qualification",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        (
            f"- `counts`: source_manifests=`{_md_cell(counts.get('source_manifests'))}`"
            f" | source_operations=`{_md_cell(counts.get('source_operations'))}`"
            f" | groups=`{_md_cell(counts.get('domain_groups', counts.get('groups')))}`"
            f" | unique_grouped_uris=`{_md_cell(counts.get('unique_grouped_uris'))}`"
            f" | missing_uris=`{_md_cell(counts.get('missing_uris'))}`"
            f" | duplicate_uris=`{_md_cell(counts.get('duplicate_uris'))}`"
            f" | metadata_drifts=`{_md_cell(counts.get('metadata_drifts'))}`"
            f" | groups_over_cap=`{_md_cell(counts.get('groups_over_cap'))}`"
            f" | max_group_operations=`{_md_cell(counts.get('max_group_operations'))}`"
        ),
        (
            f"- `authority`: `{_md_cell(report.get('authority'))}`"
            f" | `grants_execution_authority`: `{_md_cell(report.get('grants_execution_authority'))}`"
            f" | `cap_bypassed`: `{_md_cell(report.get('cap_bypassed'))}`"
            f" | `new_resolver_created`: `{_md_cell(report.get('new_resolver_created'))}`"
            f" | `auto_import`: `{_md_cell(report.get('auto_import'))}`"
            f" | `acceptance_granted`: `{_md_cell(report.get('acceptance_granted'))}`"
            f" | `production_gate`: `{_md_cell(report.get('production_gate'))}`"
        ),
        "",
        "## Groups",
        "",
    ]
    groups = report.get("groups")
    if isinstance(groups, list) and groups:
        lines.extend(
            [
                "| Group ID | Ops | Within Op Cap | Encoded Bytes | Within Byte Cap | Status |",
                "|---|---|---|---|---|---|",
            ]
        )
        for grp in groups:
            if not isinstance(grp, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(grp.get('group_id'))}` | `{_md_cell(grp.get('operation_count'))}`"
                f" | `{_md_cell(grp.get('within_operation_cap'))}`"
                f" | `{_md_cell(grp.get('encoded_bytes'))}`"
                f" | `{_md_cell(grp.get('within_byte_cap'))}`"
                f" | `{_md_cell(grp.get('status'))}` |"
            )
    else:
        lines.append("_none_")

    for heading, key in (
        ("Missing URIs", "missing_uris"),
        ("Duplicate URIs", "duplicate_uris"),
        ("Findings", "findings"),
    ):
        lines.extend(["", f"## {heading}", ""])
        items = report.get(key)
        if isinstance(items, list) and items:
            for item in items:
                lines.append(f"- `{_md_cell(item)}`")
        else:
            lines.append("_none_")

    return "\n".join(lines) + "\n"
