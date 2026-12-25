#!/usr/bin/env python3
"""Dependency-free conformance checker for wellmanifest/scope v0.7.0."""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
PACK = ROOT.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from package_documents import check_package_documents
from reference import (
    Scope,
    ScopeError,
    check_export,
    parse_device_ref,
    parse_project_path,
    parse_scope,
    parse_service_ref,
    validate_export,
    validate_project_tree,
    validate_scope_binding,
    validate_service_catalog,
    validate_visibility,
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
    PACK / "schemas/scope-export.schema.json",
    ROOT / "reference.py",
    ROOT / "reference.mjs",
    ROOT / "parity.mjs",
    ROOT / "package_documents.py",
    ROOT / "fixtures/parity.json",
)

VALID_FIXTURES = (
    ROOT / "fixtures/valid/project-tree-twinerd.json",
    ROOT / "fixtures/valid/project-tree-workspaces-users.json",
    ROOT / "fixtures/valid/project-tree-availability.json",
    ROOT / "fixtures/valid/service-catalog-heyasa.json",
    ROOT / "fixtures/valid/service-catalog-workspaces.json",
    ROOT / "fixtures/valid/scope-binding-llm.json",
    ROOT / "fixtures/valid/scope-binding-user.json",
    ROOT / "fixtures/valid/scope-binding-device.json",
    ROOT / "fixtures/valid/scope-binding-device-vm.json",
    ROOT / "fixtures/valid/visibility-offer.json",
    ROOT / "fixtures/valid/export-client.json",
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
    ROOT / "fixtures/invalid/available-without-revision.json": "SCOPE-AVAIL-001",
    ROOT / "fixtures/invalid/reference-with-revision.json": "SCOPE-AVAIL-001",
    ROOT / "fixtures/invalid/descriptor-leaks-secret.json": "SCOPE-SECRET-001",
    ROOT / "fixtures/invalid/binding-scope-mismatch.json": "SCOPE-BIND-001",
    ROOT / "fixtures/invalid/derived-reuses-source-credential.json": "SCOPE-DERIVED-001",
    ROOT / "fixtures/invalid/export-without-grant.json": "SCOPE-GRANT-001",
    ROOT / "fixtures/invalid/visibility-unknown-audience.json": "SCOPE-VISIBILITY-001",
}


PARITY_VECTORS = ROOT / "fixtures/parity.json"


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
    elif schema == "wellmanifest.scope/visibility/v1":
        validate_visibility(doc)
    elif schema == "wellmanifest.scope/export/v1":
        validate_export(doc)
    else:
        raise ScopeError("SCOPE-SCHEMA-001", f"Unrecognized schema {schema!r}")


def _directories(path: Path) -> list[Path]:
    return sorted(item for item in path.iterdir() if item.is_dir() and not item.is_symlink())


def _package_directories(root: Path, domains: set[str]) -> set[str]:
    """Project directories of a package, as `<domain>/<org>/<project>`.

    Below a declared domain every third-level directory counts. Elsewhere only a
    directory with a `scope.json` does, so that a package may hold other folders.
    """
    found = set()
    for domain in _directories(root):
        for org in _directories(domain):
            for project in _directories(org):
                if domain.name in domains or (project / "scope.json").is_file():
                    found.add(project.relative_to(root).as_posix())
    return found


def check_tree_package(doc: dict, root: Path) -> dict:
    """Check that a project tree and the directories of its package map one to one."""
    validate_project_tree(doc)
    if not root.is_dir():
        raise ScopeError("SCOPE-PATH-001", f"Package root {root} is not a directory")
    nodes = [
        node
        for domain in doc["domains"]
        for org in domain["orgs"]
        for node in org["projects"]
    ]
    present = _package_directories(root, {domain["domain"] for domain in doc["domains"]})
    counts = {"projects": len(nodes), "available": 0, "reference": 0}
    seen: set[str] = set()
    for node in nodes:
        path = node["path"]
        if path in seen:
            raise ScopeError("SCOPE-PATH-001", f"Duplicate project entry {path}")
        seen.add(path)
        if path not in present:
            raise ScopeError("SCOPE-PATH-001", f"Entry {path} has no directory in the package")
        descriptor = root / path / "scope.json"
        if not descriptor.is_file():
            raise ScopeError("SCOPE-PATH-001", f"Directory {path} has no scope.json")
        identity = load_json(descriptor)
        for key in ("domain", "org", "project", "path", "scope"):
            if identity.get(key) != node[key]:
                raise ScopeError(
                    "SCOPE-PATH-001",
                    f"{path}/scope.json declares {key} {identity.get(key)!r}, "
                    f"the tree declares {node[key]!r}",
                )
        if "availability" not in node:
            raise ScopeError("SCOPE-AVAIL-001", f"Entry {path} has no availability status")
        counts[node["availability"]] += 1
    unlisted = sorted(present - seen)
    if unlisted:
        raise ScopeError(
            "SCOPE-PATH-001", f"Directories without a tree entry: {', '.join(unlisted)}"
        )
    return counts


def _describe(scope: Scope) -> dict:
    parents = []
    parent = scope.parent
    while parent is not None:
        parents.append(parent.uri)
        parent = parent.parent
    return {"uri": scope.uri, "tier": scope.tier, "parents": parents}


def _python_result(vectors: dict, case: dict) -> dict:
    check, value = case["check"], case.get("input")
    try:
        if check == "scope":
            return _describe(parse_scope(value))
        if check == "path":
            return _describe(parse_project_path(value))
        if check == "service":
            ref = parse_service_ref(value)
            return {"uri": str(ref), "scope": _describe(ref.scope)}
        if check == "device":
            return {"uri": parse_device_ref(value).uri}
        if check == "ancestor":
            return {"ancestor": parse_scope(value[0]).is_ancestor_of(parse_scope(value[1]))}
        if check == "tree":
            tree = copy.deepcopy(vectors["tree"])
            for path, replacement in case["set"]:
                target = tree
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = replacement
            validate_project_tree(tree)
            return {"valid": True}
    except ScopeError as error:
        return {"code": error.code}
    raise ScopeError("SCOPE-SCHEMA-001", f"Unknown check {check!r} in case {case['id']}")


def run_parity(vectors_path: Path = PARITY_VECTORS) -> dict:
    """Compare Python and ESM with the expected result of every shared vector."""
    vectors = load_json(vectors_path)
    cases = vectors["cases"]
    expected = {case["id"]: case["expect"] for case in cases}
    if len(expected) != len(cases):
        raise ScopeError("SCOPE-SCHEMA-001", "Duplicate case id in the shared vectors")
    results = {"python": {case["id"]: _python_result(vectors, case) for case in cases}}
    node = shutil.which("node")
    if node is not None:
        process = subprocess.run(
            [node, str(ROOT / "parity.mjs"), str(vectors_path)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if process.returncode != 0:
            raise ScopeError("SCOPE-SCHEMA-001", f"ESM runner failed: {process.stderr.strip()}")
        results["esm"] = json.loads(process.stdout)
    for runtime, actual in results.items():
        wrong = [key for key in expected if actual.get(key) != expected[key]]
        if wrong or len(actual) != len(expected):
            detail = "; ".join(
                f"{key}: got {actual.get(key)}, expected {expected[key]}" for key in wrong
            )
            raise ScopeError("SCOPE-SCHEMA-001", f"{runtime} differs from the vectors: {detail}")
    return {
        "cases": len(cases),
        "python": "PASS",
        "esm": "PASS" if "esm" in results else "NOT_RUN: node is not installed",
    }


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
        "parity": run_parity(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="wellmanifest/scope conformance validator")
    parser.add_argument("--all", action="store_true", help="Verify docs, schemas, and all fixtures")
    parser.add_argument(
        "--parity",
        action="store_true",
        help="Compare Python and ESM on the shared vectors; fails when ESM cannot run",
    )
    parser.add_argument("--file", type=Path, help="Validate a single JSON document")
    parser.add_argument(
        "--root",
        type=Path,
        help="With --file: check a project tree against the directories of its package",
    )
    parser.add_argument(
        "--visibility",
        type=Path,
        help="With --file: check an export against the visibility profile of its owner",
    )
    parser.add_argument(
        "--documents",
        type=Path,
        metavar="ROOT",
        help="With --file: check the required documents and relative links of a package",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="With --documents: skip source files such as '*/research/imported/*'; repeatable",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON result")
    args = parser.parse_args(argv)
    if args.root and not args.file:
        parser.error("--root requires --file")
    if args.visibility and not args.file:
        parser.error("--visibility requires --file")
    if args.documents and not args.file:
        parser.error("--documents requires --file")
    if args.exclude and not args.documents:
        parser.error("--exclude requires --documents")

    if args.parity and args.file:
        parser.error("--parity does not take --file")

    try:
        if args.parity:
            parity = run_parity()
            report = {"ok": parity["esm"] == "PASS", "parity": parity}
        elif args.file:
            document = load_json(args.file)
            validate_document(document)
            report = {"ok": True, "file": str(args.file)}
            if args.root:
                report["package"] = check_tree_package(document, args.root)
            if args.visibility:
                check_export(document, load_json(args.visibility))
            if args.documents:
                report["documents"] = check_package_documents(
                    document, args.documents, args.exclude
                )
                report["ok"] = report["documents"]["ok"]
        else:
            report = run_all()
        if args.json:
            print(json.dumps(report, indent=2))
        elif args.parity:
            print(f"{'OK' if report['ok'] else 'FAIL'}: {report['parity']}")
        elif args.documents:
            result = report["documents"]
            missing, broken = result["missing_documents"], result["broken_links"]
            for name in missing:
                print(f"SCOPE-DOC-001: {name}: missing document")
            for name in result["empty_documents"]:
                print(f"SCOPE-DOC-001: {name}: no content, also not behind its links")
            for copy in result["repeated_content"]:
                print(f"SCOPE-DOC-001: {copy['file']}: repeats a paragraph of {copy['canonical']}")
            for link in broken:
                print(f"SCOPE-DOC-001: {link['file']}: {link['target']}: {link['problem']}")
            print(
                f"{'OK' if report['ok'] else 'FAIL'}: {result['projects']} projects, "
                f"{result['files']} files, {result['excluded_files']} excluded, "
                f"{len(missing)} missing, {len(result['empty_documents'])} empty and "
                f"{len(result['repeated_content'])} repeated documents, {len(broken)} of "
                f"{result['relative_links']} relative links broken, "
                f"{result['external_links_not_checked']} external links not checked"
            )
        else:
            print(
                f"OK: {len(report.get('valid_fixtures', []))} valid fixtures, "
                f"{len(report.get('invalid_fixtures_rejected', []))} negative fixtures rejected, "
                f"shared vectors: {report['parity']}"
                if "valid_fixtures" in report
                else f"OK: {report['file']}"
            )
        return 0 if report["ok"] else 1
    except ScopeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "code": exc.code, "message": exc.message}))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
