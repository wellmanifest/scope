#!/usr/bin/env python3
"""Dependency-free conformance checker for wellmanifest/scope v0.3.0."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
PACK = ROOT.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reference import (
    ScopeError,
    validate_project_tree,
    validate_scope_binding,
    validate_service_catalog,
)

REQUIRED_FILES = (
    PACK / "README.md",
    PACK / "AGENTS.md",
    PACK / "CLAUDE.md",
    PACK / "GEMINI.md",
    PACK / "VERSION",
    PACK / "dsl-manifest.json",
    PACK / "docs/README.md",
    PACK / "docs/SPEC.md",
    PACK / "docs/ARCHITECTURE.md",
    PACK / "docs/ADOPTION_GUIDE.md",
    PACK / "schemas/scope-uri.schema.json",
    PACK / "schemas/project-tree.schema.json",
    PACK / "schemas/service-catalog.schema.json",
    PACK / "schemas/scope-binding.schema.json",
    ROOT / "reference.py",
    ROOT / "reference.mjs",
)

VALID_FIXTURES = (
    ROOT / "fixtures/valid/project-tree-twinerd.json",
    ROOT / "fixtures/valid/project-tree-workspaces-users.json",
    ROOT / "fixtures/valid/service-catalog-heyasa.json",
    ROOT / "fixtures/valid/service-catalog-workspaces.json",
    ROOT / "fixtures/valid/scope-binding-llm.json",
    ROOT / "fixtures/valid/scope-binding-user.json",
    ROOT / "fixtures/valid/scope-binding-device.json",
    ROOT / "fixtures/valid/scope-binding-device-vm.json",
)

INVALID_FIXTURES = {
    ROOT / "fixtures/invalid/scope-six-segments.json": "SCOPE-URI-001",
    ROOT / "fixtures/invalid/service-missing-unit.json": "SCOPE-URI-002",
    ROOT / "fixtures/invalid/service-seven-segments.json": "SCOPE-URI-002",
    ROOT / "fixtures/invalid/device-in-scope.json": "SCOPE-URI-003",
    ROOT / "fixtures/invalid/device-of-another-account.json": "SCOPE-DEVICE-001",
    ROOT / "fixtures/invalid/runtime-without-place.json": "SCOPE-SCHEMA-001",
    ROOT / "fixtures/invalid/project-uppercase-org.json": "SCOPE-URI-001",
    ROOT / "fixtures/invalid/path-traversal.json": "SCOPE-PATH-001",
    ROOT / "fixtures/invalid/workspace-path-mismatch.json": "SCOPE-PATH-001",
    ROOT / "fixtures/invalid/user-skips-workspace.json": "SCOPE-PATH-001",
    ROOT / "fixtures/invalid/descriptor-leaks-secret.json": "SCOPE-SECRET-001",
    ROOT / "fixtures/invalid/binding-scope-mismatch.json": "SCOPE-BIND-001",
    ROOT / "fixtures/invalid/derived-reuses-source-credential.json": "SCOPE-DERIVED-001",
}


def load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:
        raise ScopeError("SCOPE-SCHEMA-001", f"Invalid JSON in {path.name}: {error}") from error
    if not isinstance(data, dict):
        raise ScopeError("SCOPE-SCHEMA-001", f"Expected JSON object in {path.name}")
    return data


def validate_document(doc: dict) -> None:
    schema = doc.get("schema")
    if schema == "wellmanifest.scope/project-tree/v1":
        validate_project_tree(doc)
    elif schema in {"wellmanifest.scope/service-catalog/v1", "prepanel.service-catalog/v1"}:
        validate_service_catalog(doc)
    elif schema == "wellmanifest.scope/binding/v1":
        validate_scope_binding(doc)
    else:
        raise ScopeError("SCOPE-SCHEMA-001", f"Unrecognized schema {schema!r}")


def run_all() -> dict:
    missing = [str(path.relative_to(PACK)) for path in REQUIRED_FILES if not path.is_file()]
    if missing:
        raise ScopeError("SCOPE-SCHEMA-001", f"Missing required files: {', '.join(missing)}")

    for schema_path in sorted((PACK / "schemas").glob("*.json")):
        load_json(schema_path)
    load_json(PACK / "dsl-manifest.json")

    validated = []
    for fixture in VALID_FIXTURES:
        validate_document(load_json(fixture))
        validated.append(str(fixture.relative_to(PACK)))

    rejected = []
    for fixture, expected_code in INVALID_FIXTURES.items():
        try:
            validate_document(load_json(fixture))
        except ScopeError as exc:
            if exc.code != expected_code:
                raise ScopeError(
                    "SCOPE-SCHEMA-001",
                    f"{fixture.name} failed with {exc.code}, expected {expected_code}",
                ) from exc
            rejected.append({"file": str(fixture.relative_to(PACK)), "code": exc.code})
        else:
            raise ScopeError("SCOPE-SCHEMA-001", f"{fixture.name} unexpectedly passed validation")

    return {
        "schema": "wellmanifest.scope/conformance-report/v1",
        "ok": True,
        "required_files": len(REQUIRED_FILES),
        "valid_fixtures": validated,
        "invalid_fixtures_rejected": rejected,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="wellmanifest/scope conformance validator")
    parser.add_argument("--all", action="store_true", help="Verify docs, schemas, and all fixtures")
    parser.add_argument("--file", type=Path, help="Validate a single JSON document")
    parser.add_argument("--json", action="store_true", help="Emit JSON result")
    args = parser.parse_args(argv)

    try:
        if args.file:
            validate_document(load_json(args.file))
            report = {"ok": True, "file": str(args.file)}
        else:
            report = run_all()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"OK: {len(report.get('valid_fixtures', []))} valid fixtures, "
                f"{len(report.get('invalid_fixtures_rejected', []))} negative fixtures rejected"
                if "valid_fixtures" in report
                else f"OK: {report['file']}"
            )
        return 0
    except ScopeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "code": exc.code, "message": exc.message}))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
