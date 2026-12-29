# Ticket 019: Register source diff operations in DockURI catalog manifest

- **ID**: ticket-019
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register the Atlas r6.49 / `GAP-REG-SOURCE-DIFF-006` pure read-only operations
(`build_source_diff` and `verify_source_diff` from `standard/source_diff.py`)
in `operations/dockuri.json`, preserving all 4 existing operations intact and
keeping `authority: "catalog_only_no_execution_grant"` and
`grants_execution_authority: false`. Does not modify `dsl-manifest.json`,
`VERSION`, `schemas/*`, or `standard/*`.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares 6 unique read-only/pure operations including `proc://wellmanifest-scope/source-diff/v1` and `proc://wellmanifest-scope/verify-source-diff/v1` with `owner` audience support and `HOLD` non-authority invariants.
- [x] AC-02: `tests/test_dockuri_manifest.py` verifies all 6 operations are secret-free, closed, and resolve via `runtimeRef` to callable symbols.
- [x] AC-03: `pytest -q tests/`, `unittest discover`, and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
