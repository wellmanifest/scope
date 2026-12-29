# SPDX-License-Identifier: Apache-2.0
"""Build and verify read-only, Scope-audience-gated 3-version source diffs.

Reuses ``reference.create_export``, ``reference.check_export``,
``reference.parse_scope``, ``reference.validate_visibility``, and
``return_receipt`` helpers without extending Scope syntax or modifying
``dsl-manifest.json``. Diffs grant no execution, import, or approval authority.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from reference import (
    AUDIENCES,
    ScopeError,
    check_export,
    create_export,
    parse_scope,
    validate_visibility,
)
from return_receipt import (
    _has_incomplete_snapshot,
    _is_digest,
    _md_cell,
    _scan_payload,
    canonical_sha256,
)

SOURCE_DIFF_SCHEMA = "wellmanifest.scope/source-diff/v1"
SOURCE_DIFF_VERIFICATION_SCHEMA = "wellmanifest.scope/source-diff-verification/v1"
VERSION_NAMES = ("base", "local", "incoming")
DIFF_PAIRS = (("base", "local"), ("base", "incoming"), ("local", "incoming"))
DIFF_KEYS = tuple(f"{left}_to_{right}" for left, right in DIFF_PAIRS)
MAX_SOURCE_BYTES = 512 * 1024

_TOP_LEVEL_FIELDS = frozenset({
    "schema",
    "scope",
    "audience",
    "status",
    "changed",
    "available_versions",
    "missing_versions",
    "incomplete_versions",
    "exports",
    "diffs",
    "provenance",
    "authority",
    "auto_import",
    "execution_allowed",
    "production_gate",
})
_PROVENANCE_FIELDS = frozenset({
    "source_sha256",
    "exported_sha256",
    "redaction_applied",
    "versions",
})
_VERSION_PROVENANCE_FIELDS = frozenset({
    "present",
    "source_sha256",
    "exported_sha256",
    "redaction_applied",
    "complete",
})
_UNKNOWN_FINDINGS = frozenset({"incomplete_source_versions", "incomplete_snapshot"})
_ALLOWED_STATUSES = frozenset({"UNKNOWN", "DIFF_READY", "UNCHANGED"})


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ScopeError("SCOPE-DIFF-001", f"value is not canonical JSON: {exc}") from exc


def _render_pretty_lines(value: Mapping[str, Any]) -> list[str]:
    return (
        json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    ).splitlines(keepends=True)


def _compute_diffs(exports: Mapping[str, Any]) -> dict[str, str | None]:
    rendered: dict[str, list[str]] = {}
    for name in VERSION_NAMES:
        doc = exports.get(name)
        if isinstance(doc, Mapping) and isinstance(doc.get("data"), Mapping):
            try:
                rendered[name] = _render_pretty_lines(doc["data"])
            except (TypeError, ValueError):
                pass
    diffs: dict[str, str | None] = {}
    for left, right in DIFF_PAIRS:
        key = f"{left}_to_{right}"
        if left in rendered and right in rendered:
            diffs[key] = "".join(
                difflib.unified_diff(
                    rendered[left],
                    rendered[right],
                    fromfile=left,
                    tofile=right,
                )
            )
        else:
            diffs[key] = None
    return diffs


def _compute_status(
    available: list[str],
    missing: list[str],
    incomplete: list[str],
    version_prov: Mapping[str, Mapping[str, Any]],
) -> tuple[bool, str]:
    digests = {
        version_prov[name]["exported_sha256"]
        for name in available
        if _is_digest(version_prov[name].get("exported_sha256"))
    }
    changed = len(digests) > 1
    if missing or incomplete:
        return changed, "UNKNOWN"
    return changed, ("DIFF_READY" if changed else "UNCHANGED")


def build_source_diff(
    versions: Mapping[str, Mapping[str, Any] | None],
    *,
    scope: str,
    audience: str,
    visibility: Mapping[str, Any],
    grant: Any,
    now: datetime,
    expected_raw_sha256: Mapping[str, str] | None = None,
    max_source_bytes: int = MAX_SOURCE_BYTES,
) -> dict[str, Any]:
    """Build an audience-gated, non-authoritative 3-version source diff."""
    if not isinstance(versions, Mapping) or not versions:
        raise ScopeError("SCOPE-DIFF-001", "versions must be a non-empty mapping")
    unknown_keys = set(versions) - set(VERSION_NAMES)
    if unknown_keys:
        raise ScopeError(
            "SCOPE-DIFF-001", f"unexpected version names: {sorted(unknown_keys)}"
        )
    if type(max_source_bytes) is not int or max_source_bytes <= 0:
        raise ScopeError("SCOPE-DIFF-001", "max_source_bytes must be a positive int")

    selected_scope = parse_scope(scope)
    if not isinstance(audience, str) or audience not in AUDIENCES:
        raise ScopeError("SCOPE-GRANT-001", f"Unknown audience {audience!r}")
    validate_visibility(visibility)

    expected_map: dict[str, str] = {}
    if expected_raw_sha256 is not None:
        if not isinstance(expected_raw_sha256, Mapping):
            raise ScopeError("SCOPE-DIFF-001", "expected_raw_sha256 must be a mapping")
        extra_expected = set(expected_raw_sha256) - set(VERSION_NAMES)
        if extra_expected:
            raise ScopeError(
                "SCOPE-DIFF-001",
                f"unexpected expected_raw_sha256 keys: {sorted(extra_expected)}",
            )
        for name, digest in expected_raw_sha256.items():
            if not _is_digest(digest):
                raise ScopeError(
                    "SCOPE-DIFF-001",
                    f"expected_raw_sha256[{name!r}] must be a 64-hex SHA-256 digest",
                )
            expected_map[name] = digest

    exports: dict[str, dict[str, Any] | None] = {}
    version_prov: dict[str, dict[str, Any]] = {}
    available: list[str] = []
    missing: list[str] = []
    incomplete: list[str] = []

    for name in VERSION_NAMES:
        record = versions.get(name)
        if record is None:
            if name in expected_map:
                raise ScopeError(
                    "SCOPE-DIFF-001",
                    f"expected_raw_sha256 provided for missing version {name!r}",
                )
            exports[name] = None
            version_prov[name] = {
                "present": False,
                "source_sha256": None,
                "exported_sha256": None,
                "redaction_applied": None,
                "complete": None,
            }
            missing.append(name)
            continue

        if not isinstance(record, Mapping):
            raise ScopeError("SCOPE-DIFF-001", f"version {name!r} must be a mapping or None")
        if (
            record.get("authority") is True
            or record.get("auto_import") is True
            or record.get("execution_allowed") is True
        ):
            raise ScopeError(
                "SCOPE-DIFF-001",
                f"version {name!r} cannot claim authority, auto_import, or execution_allowed",
            )

        raw_bytes = _canonical_bytes(record)
        if len(raw_bytes) > max_source_bytes:
            raise ScopeError(
                "SCOPE-DIFF-001",
                f"version {name!r} exceeds max_source_bytes ({len(raw_bytes)} > {max_source_bytes})",
            )
        raw_sha = hashlib.sha256(raw_bytes).hexdigest()
        if name in expected_map and raw_sha != expected_map[name]:
            raise ScopeError(
                "SCOPE-DIFF-001",
                f"raw source digest mismatch for version {name!r}",
            )

        export_doc = create_export(
            record,
            scope=selected_scope.uri,
            audience=audience,
            visibility=visibility,
            grant=grant,
            now=now,
        )
        exported_sha = canonical_sha256(export_doc["data"])
        redacted = exported_sha != raw_sha
        complete = not _has_incomplete_snapshot(export_doc["data"])

        exports[name] = export_doc
        version_prov[name] = {
            "present": True,
            "source_sha256": raw_sha,
            "exported_sha256": exported_sha,
            "redaction_applied": redacted,
            "complete": complete,
        }
        available.append(name)
        if not complete:
            incomplete.append(name)

    diffs = _compute_diffs(exports)
    bundle_source_sha = canonical_sha256(
        {n: version_prov[n]["source_sha256"] for n in VERSION_NAMES}
    )
    bundle_exported_sha = canonical_sha256(
        {n: version_prov[n]["exported_sha256"] for n in VERSION_NAMES}
    )
    bundle_redacted = any(version_prov[n]["redaction_applied"] is True for n in VERSION_NAMES)
    changed, status = _compute_status(available, missing, incomplete, version_prov)

    return {
        "schema": SOURCE_DIFF_SCHEMA,
        "scope": selected_scope.uri,
        "audience": audience,
        "status": status,
        "changed": changed,
        "available_versions": available,
        "missing_versions": missing,
        "incomplete_versions": incomplete,
        "exports": exports,
        "diffs": diffs,
        "provenance": {
            "source_sha256": bundle_source_sha,
            "exported_sha256": bundle_exported_sha,
            "redaction_applied": bundle_redacted,
            "versions": version_prov,
        },
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "production_gate": "HOLD",
    }


def _verification_result(
    *,
    status: str,
    scope: str,
    audience: str,
    source_sha256: str | None,
    exported_sha256: str | None,
    redaction_applied: bool | None,
    findings: list[str],
) -> dict[str, Any]:
    summary_payload = {
        "status": status,
        "scope": scope,
        "audience": audience,
        "source_sha256": source_sha256,
        "exported_sha256": exported_sha256,
        "redaction_applied": redaction_applied,
        "findings": findings,
    }
    return {
        "schema": SOURCE_DIFF_VERIFICATION_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        "scope": scope,
        "audience": audience,
        "source_sha256": source_sha256,
        "exported_sha256": exported_sha256,
        "redaction_applied": redaction_applied,
        "findings": tuple(findings),
        "receipt_digest": canonical_sha256(summary_payload),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _append_unique(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def verify_source_diff(
    diff_doc: Mapping[str, Any],
    *,
    visibility: Mapping[str, Any],
    expected_scope: str,
    expected_audience: str,
    expected_source_sha256: Mapping[str, str] | None = None,
    require_complete: bool = True,
) -> dict[str, Any]:
    """Verify a 3-version source diff against Scope visibility, provenance, and redaction."""
    if type(require_complete) is not bool:
        raise TypeError("require_complete must be a bool")

    findings: list[str] = []
    try:
        validate_visibility(visibility)
    except ScopeError as exc:
        _append_unique(findings, exc.code)
        return _verification_result(
            status="FAIL",
            scope=expected_scope,
            audience=expected_audience,
            source_sha256=None,
            exported_sha256=None,
            redaction_applied=None,
            findings=findings,
        )

    if not isinstance(diff_doc, Mapping) or set(diff_doc) != _TOP_LEVEL_FIELDS:
        _append_unique(findings, "invalid_source_diff_structure")
        return _verification_result(
            status="FAIL",
            scope=expected_scope,
            audience=expected_audience,
            source_sha256=None,
            exported_sha256=None,
            redaction_applied=None,
            findings=findings,
        )

    if diff_doc.get("schema") != SOURCE_DIFF_SCHEMA:
        _append_unique(findings, "invalid_source_diff_schema")
    if (
        diff_doc.get("authority") is not False
        or diff_doc.get("auto_import") is not False
        or diff_doc.get("execution_allowed") is not False
        or diff_doc.get("production_gate") != "HOLD"
    ):
        _append_unique(findings, "authority_violation")
    if diff_doc.get("scope") != expected_scope:
        _append_unique(findings, "scope_mismatch")
    if diff_doc.get("audience") != expected_audience:
        _append_unique(findings, "audience_mismatch")

    exports = diff_doc.get("exports")
    diffs = diff_doc.get("diffs")
    provenance = diff_doc.get("provenance")

    if not isinstance(exports, Mapping) or set(exports) != set(VERSION_NAMES):
        _append_unique(findings, "invalid_exports")
        exports = {}
    if not isinstance(diffs, Mapping) or set(diffs) != set(DIFF_KEYS):
        _append_unique(findings, "invalid_diffs")
        diffs = {}
    if not isinstance(provenance, Mapping) or set(provenance) != _PROVENANCE_FIELDS:
        _append_unique(findings, "invalid_provenance")
        provenance = {}

    prov_versions = provenance.get("versions") if isinstance(provenance, Mapping) else None
    if not isinstance(prov_versions, Mapping) or set(prov_versions) != set(VERSION_NAMES):
        if provenance:
            _append_unique(findings, "invalid_provenance")
        prov_versions = {}

    expected_map: dict[str, str] = {}
    if expected_source_sha256 is not None:
        if not isinstance(expected_source_sha256, Mapping) or (
            set(expected_source_sha256) - set(VERSION_NAMES)
        ):
            _append_unique(findings, "invalid_expected_source_sha256")
        else:
            for name, digest in expected_source_sha256.items():
                if not _is_digest(digest):
                    _append_unique(findings, "invalid_expected_source_sha256")
                else:
                    expected_map[name] = digest

    recomputed_source_map: dict[str, str | None] = {}
    recomputed_exported_map: dict[str, str | None] = {}
    recomputed_redacted_flags: list[bool] = []
    recomputed_available: list[str] = []
    recomputed_missing: list[str] = []
    recomputed_incomplete: list[str] = []
    recomputed_vprov: dict[str, dict[str, Any]] = {}

    for name in VERSION_NAMES:
        export_doc = exports.get(name) if exports else None
        vprov = prov_versions.get(name) if prov_versions else None
        if not isinstance(vprov, Mapping) or set(vprov) != _VERSION_PROVENANCE_FIELDS:
            if prov_versions:
                _append_unique(findings, "invalid_provenance")
            recomputed_source_map[name] = None
            recomputed_exported_map[name] = None
            recomputed_missing.append(name)
            recomputed_vprov[name] = {"exported_sha256": None}
            continue

        present = vprov.get("present")
        v_source = vprov.get("source_sha256")
        v_exported = vprov.get("exported_sha256")
        v_redacted = vprov.get("redaction_applied")
        v_complete = vprov.get("complete")

        if type(present) is not bool:
            _append_unique(findings, "invalid_provenance")
            recomputed_missing.append(name)
            recomputed_source_map[name] = None
            recomputed_exported_map[name] = None
            recomputed_vprov[name] = {"exported_sha256": None}
            continue

        if not present:
            if (
                export_doc is not None
                or v_source is not None
                or v_exported is not None
                or v_redacted is not None
                or v_complete is not None
            ):
                _append_unique(findings, "invalid_provenance")
            if name in expected_map:
                _append_unique(findings, "source_digest_mismatch")
            recomputed_source_map[name] = None
            recomputed_exported_map[name] = None
            recomputed_missing.append(name)
            recomputed_vprov[name] = {"exported_sha256": None}
            continue

        recomputed_available.append(name)
        if not isinstance(export_doc, Mapping):
            _append_unique(findings, "invalid_exports")
            recomputed_source_map[name] = v_source if _is_digest(v_source) else None
            recomputed_exported_map[name] = None
            recomputed_vprov[name] = {"exported_sha256": None}
            continue

        try:
            check_export(export_doc, visibility)
        except ScopeError as exc:
            _append_unique(findings, f"scope_export_error:{exc.code}")
        if export_doc.get("scope") != expected_scope:
            _append_unique(findings, "scope_mismatch")
        if export_doc.get("audience") != expected_audience:
            _append_unique(findings, "audience_mismatch")

        if not _is_digest(v_source):
            _append_unique(findings, "invalid_source_digest")
        elif name in expected_map and v_source != expected_map[name]:
            _append_unique(findings, "source_digest_mismatch")

        actual_exported: str | None = None
        if "data" in export_doc:
            try:
                actual_exported = canonical_sha256(export_doc["data"])
            except ScopeError:
                actual_exported = None
        if not _is_digest(v_exported) or actual_exported is None or v_exported != actual_exported:
            _append_unique(findings, "exported_digest_mismatch")

        if type(v_redacted) is not bool:
            _append_unique(findings, "invalid_redaction_flag")
        else:
            recomputed_redacted_flags.append(v_redacted)
            if (
                _is_digest(v_source)
                and _is_digest(v_exported)
                and v_source != v_exported
                and v_redacted is not True
            ):
                _append_unique(findings, "unacknowledged_redaction")

        actual_complete = not _has_incomplete_snapshot(export_doc.get("data"))
        if type(v_complete) is not bool or v_complete != actual_complete:
            _append_unique(findings, "invalid_completeness_flag")
        if not actual_complete:
            recomputed_incomplete.append(name)

        recomputed_source_map[name] = v_source if isinstance(v_source, str) else None
        recomputed_exported_map[name] = actual_exported
        recomputed_vprov[name] = {"exported_sha256": actual_exported}

    bundle_source = provenance.get("source_sha256") if provenance else None
    bundle_exported = provenance.get("exported_sha256") if provenance else None
    bundle_redacted = provenance.get("redaction_applied") if provenance else None

    if provenance:
        expected_bundle_source = canonical_sha256(recomputed_source_map)
        expected_bundle_exported = canonical_sha256(recomputed_exported_map)
        expected_bundle_redacted = any(recomputed_redacted_flags)
        if not _is_digest(bundle_source) or bundle_source != expected_bundle_source:
            _append_unique(findings, "source_digest_mismatch")
        if not _is_digest(bundle_exported) or bundle_exported != expected_bundle_exported:
            _append_unique(findings, "exported_digest_mismatch")
        if type(bundle_redacted) is not bool or bundle_redacted != expected_bundle_redacted:
            _append_unique(findings, "invalid_redaction_flag")

    if exports and diffs:
        expected_diffs = _compute_diffs(exports)
        for key in DIFF_KEYS:
            if diffs.get(key) != expected_diffs[key]:
                _append_unique(findings, "diff_mismatch")
                break

    if (
        diff_doc.get("available_versions") != recomputed_available
        or diff_doc.get("missing_versions") != recomputed_missing
        or diff_doc.get("incomplete_versions") != recomputed_incomplete
    ):
        _append_unique(findings, "version_summary_mismatch")

    expected_changed, expected_status = _compute_status(
        recomputed_available, recomputed_missing, recomputed_incomplete, recomputed_vprov
    )
    if type(diff_doc.get("changed")) is not bool or diff_doc.get("changed") != expected_changed:
        _append_unique(findings, "status_mismatch")
    if diff_doc.get("status") not in _ALLOWED_STATUSES or diff_doc.get("status") != expected_status:
        _append_unique(findings, "status_mismatch")

    if require_complete:
        if recomputed_missing:
            _append_unique(findings, "incomplete_source_versions")
        if recomputed_incomplete:
            _append_unique(findings, "incomplete_snapshot")

    hard = [f for f in findings if f not in _UNKNOWN_FINDINGS]
    if hard:
        status = "FAIL"
    elif findings:
        status = "UNKNOWN"
    else:
        status = "PASS"

    return _verification_result(
        status=status,
        scope=expected_scope,
        audience=expected_audience,
        source_sha256=bundle_source if isinstance(bundle_source, str) else None,
        exported_sha256=bundle_exported if isinstance(bundle_exported, str) else None,
        redaction_applied=bundle_redacted if type(bundle_redacted) is bool else None,
        findings=findings,
    )


def render_source_diff_verification_markdown(report: Mapping[str, Any]) -> str:
    """Render a Scope source-diff verification report as deterministic Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != SOURCE_DIFF_VERIFICATION_SCHEMA:
        raise ValueError("invalid_source_diff_verification_schema")
    if (
        report.get("authority") is not False
        or report.get("auto_import") is not False
        or report.get("execution_allowed") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")

    raw_findings = report.get("findings")
    if isinstance(raw_findings, (str, bytes)) or not isinstance(raw_findings, (list, tuple)):
        raise ValueError("invalid_source_diff_verification_findings")
    summary_payload = {
        "status": report.get("status"),
        "scope": report.get("scope"),
        "audience": report.get("audience"),
        "source_sha256": report.get("source_sha256"),
        "exported_sha256": report.get("exported_sha256"),
        "redaction_applied": report.get("redaction_applied"),
        "findings": list(raw_findings),
    }
    if canonical_sha256(summary_payload) != report.get("receipt_digest"):
        raise ValueError("receipt_digest_mismatch")

    sec_findings: list[str] = []
    _scan_payload(report, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# Scope Source Diff Verification",
        "",
        f"- `receipt_digest`: `{_md_cell(report.get('receipt_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `scope`: `{_md_cell(report.get('scope'))}` | `audience`: `{_md_cell(report.get('audience'))}`",
        "",
        "## Provenance",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `source_sha256` | `{_md_cell(report.get('source_sha256'))}` |",
        f"| `exported_sha256` | `{_md_cell(report.get('exported_sha256'))}` |",
        f"| `redaction_applied` | `{_md_cell(report.get('redaction_applied'))}` |",
        "",
        "## Findings",
        "",
    ]
    if raw_findings:
        for item in raw_findings:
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
