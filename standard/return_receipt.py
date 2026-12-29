# SPDX-License-Identifier: Apache-2.0
"""Compose read-only return receipts and verification from Scope visibility contracts.

Reuses ``reference.create_export``, ``reference.check_export``, and
``reference.validate_visibility`` without extending Scope syntax or modifying
``dsl-manifest.json``. Receipts grant no execution, import, or approval authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from reference import ScopeError, check_export, create_export, validate_visibility

RETURN_RECEIPT_SCHEMA = "wellmanifest.scope/return-receipt/v1"
VERIFICATION_SCHEMA = "wellmanifest.scope/return-verification/v1"

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_RECEIPT_FIELDS = frozenset({
    "schema",
    "export",
    "provenance",
    "authority",
    "auto_import",
    "execution_allowed",
    "production_gate",
})
_PROVENANCE_FIELDS = frozenset({"source_sha256", "exported_sha256", "redaction_applied"})
_UNKNOWN_FINDINGS = frozenset({"incomplete_snapshot", "missing_source_digest"})


def canonical_sha256(value: Any) -> str:
    """Return the lowercase 64-hex SHA-256 digest of canonical JSON."""
    try:
        raw = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ScopeError("SCOPE-RETURN-001", f"value is not canonical JSON: {exc}") from exc
    return hashlib.sha256(raw).hexdigest()


def _has_incomplete_snapshot(data: Any) -> bool:
    """Detect any nested snapshot explicitly marked ``complete: False``."""
    if isinstance(data, Mapping):
        if data.get("complete") is False:
            return True
        return any(_has_incomplete_snapshot(child) for child in data.values())
    if isinstance(data, (list, tuple)):
        return any(_has_incomplete_snapshot(item) for item in data)
    return False


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST_RE.fullmatch(value))


def export_return_receipt(
    reconcile_payload: Mapping[str, Any],
    *,
    scope: str,
    audience: str,
    visibility: Mapping[str, Any],
    grant: Any,
    now: datetime,
    source_sha256: str | None = None,
    redaction_applied: bool | None = None,
) -> dict[str, Any]:
    """Export a visibility-audited, non-authoritative return receipt."""
    if not isinstance(reconcile_payload, Mapping):
        raise ScopeError("SCOPE-RETURN-001", "reconcile_payload must be a mapping")
    if (
        reconcile_payload.get("authority") is True
        or reconcile_payload.get("auto_import") is True
        or reconcile_payload.get("execution_allowed") is True
    ):
        raise ScopeError("SCOPE-RETURN-001", "payload cannot claim authority or auto_import")

    if source_sha256 is None:
        raw_source_digest = canonical_sha256(reconcile_payload)
    elif _is_digest(source_sha256):
        raw_source_digest = source_sha256
    else:
        raise ScopeError("SCOPE-RETURN-001", "source_sha256 must be a 64-hex SHA-256 digest")

    if redaction_applied is not None and type(redaction_applied) is not bool:
        raise ScopeError("SCOPE-RETURN-001", "redaction_applied must be a bool or None")

    export_doc = create_export(
        reconcile_payload,
        scope=scope,
        audience=audience,
        visibility=visibility,
        grant=grant,
        now=now,
    )
    exported_digest = canonical_sha256(export_doc["data"])
    was_redacted = exported_digest != raw_source_digest
    if was_redacted and redaction_applied is False:
        raise ScopeError(
            "SCOPE-RETURN-001",
            "redaction occurred but redaction_applied was declared False",
        )
    effective_redacted = was_redacted if redaction_applied is None else redaction_applied

    return {
        "schema": RETURN_RECEIPT_SCHEMA,
        "export": export_doc,
        "provenance": {
            "source_sha256": raw_source_digest,
            "exported_sha256": exported_digest,
            "redaction_applied": effective_redacted,
        },
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "production_gate": "HOLD",
    }


def _check_provenance(
    provenance: Any,
    export_doc: Any,
    expected_source_sha256: str | None,
    findings: list[str],
) -> tuple[str | None, str | None, bool | None]:
    if not isinstance(provenance, Mapping) or set(provenance) != _PROVENANCE_FIELDS:
        findings.append("invalid_provenance")
        return None, None, None

    prov_source = provenance.get("source_sha256")
    prov_exported = provenance.get("exported_sha256")
    prov_redacted = provenance.get("redaction_applied")

    if prov_source is None:
        findings.append("missing_source_digest")
    elif not _is_digest(prov_source):
        findings.append("invalid_source_digest")
    elif expected_source_sha256 is not None and prov_source != expected_source_sha256:
        findings.append("source_digest_mismatch")

    actual_exported: str | None = None
    if isinstance(export_doc, Mapping) and "data" in export_doc:
        try:
            actual_exported = canonical_sha256(export_doc["data"])
        except ScopeError:
            actual_exported = None
    if not _is_digest(prov_exported) or actual_exported is None or prov_exported != actual_exported:
        findings.append("exported_digest_mismatch")

    if type(prov_redacted) is not bool:
        findings.append("invalid_redaction_flag")
    elif (
        _is_digest(prov_source)
        and _is_digest(prov_exported)
        and prov_source != prov_exported
        and prov_redacted is not True
    ):
        findings.append("unacknowledged_redaction")

    return (
        prov_source if isinstance(prov_source, str) else None,
        prov_exported if isinstance(prov_exported, str) else None,
        prov_redacted if type(prov_redacted) is bool else None,
    )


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
        "schema": VERIFICATION_SCHEMA,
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


def verify_return_receipt(
    receipt: Mapping[str, Any],
    *,
    visibility: Mapping[str, Any],
    expected_scope: str,
    expected_audience: str,
    expected_source_sha256: str | None = None,
    require_complete: bool = True,
) -> dict[str, Any]:
    """Verify a return receipt against Scope visibility, provenance, and completeness."""
    if type(require_complete) is not bool:
        raise TypeError("require_complete must be a bool")

    findings: list[str] = []
    try:
        validate_visibility(visibility)
    except ScopeError as exc:
        findings.append(exc.code)
        return _verification_result(
            status="FAIL",
            scope=expected_scope,
            audience=expected_audience,
            source_sha256=None,
            exported_sha256=None,
            redaction_applied=None,
            findings=findings,
        )

    if not isinstance(receipt, Mapping) or set(receipt) != _RECEIPT_FIELDS:
        findings.append("invalid_receipt_structure")
        return _verification_result(
            status="FAIL",
            scope=expected_scope,
            audience=expected_audience,
            source_sha256=None,
            exported_sha256=None,
            redaction_applied=None,
            findings=findings,
        )

    if receipt.get("schema") != RETURN_RECEIPT_SCHEMA:
        findings.append("invalid_receipt_schema")
    if (
        receipt.get("authority") is not False
        or receipt.get("auto_import") is not False
        or receipt.get("execution_allowed") is not False
        or receipt.get("production_gate") != "HOLD"
    ):
        findings.append("authority_violation")

    export_doc = receipt.get("export")
    if isinstance(export_doc, Mapping):
        try:
            check_export(export_doc, visibility)
        except ScopeError as exc:
            findings.append(f"scope_export_error:{exc.code}")
        if export_doc.get("scope") != expected_scope:
            findings.append("scope_mismatch")
        if export_doc.get("audience") != expected_audience:
            findings.append("audience_mismatch")
    else:
        findings.append("invalid_export")

    prov_source, prov_exported, prov_redacted = _check_provenance(
        receipt.get("provenance"),
        export_doc,
        expected_source_sha256,
        findings,
    )

    if require_complete and isinstance(export_doc, Mapping) and _has_incomplete_snapshot(
        export_doc.get("data")
    ):
        findings.append("incomplete_snapshot")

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
        source_sha256=prov_source,
        exported_sha256=prov_exported,
        redaction_applied=prov_redacted,
        findings=findings,
    )
