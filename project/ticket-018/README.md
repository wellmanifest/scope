# Ticket 018: Add Scope-audience-gated 3-version source diff builder and verifier

- **ID**: ticket-018
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Close Atlas r6.48 `GAP-REG-SOURCE-DIFF-006` by adding a read-only,
Scope-audience-gated 3-version (`base`, `local`, `incoming`) source diff builder
and verifier (`standard/source_diff.py`) with separate `source_sha256` and
redacted `exported_sha256` provenance, reusing existing `standard/reference.py`
and `standard/return_receipt.py` contracts without modifying `dsl-manifest.json`,
`VERSION`, `schemas/*`, or `standard/reference.py`.

## Acceptance criteria

- [x] AC-01: `build_source_diff` enforces scope, grant, audience (`client`/`contractor`/`owner`), visibility filtering, secret-free checks, size limits, and optional `expected_raw_sha256` before emitting diffs.
- [x] AC-02: `verify_source_diff` verifies structure, non-authority flags, per-version and bundle `source_sha256`/`exported_sha256`, redaction acknowledgment, recomputed diffs, and completeness status (`PASS`/`UNKNOWN`/`FAIL`).
- [x] AC-03: Zero-skip unit tests in `tests/test_source_diff.py`, existing suites, and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
