# Ticket 033: Add read-only source-pin audit qualifier for Atlas r6.60

- **ID**: ticket-033
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user `kontynuuj`, Scope Ecosystem Atlas r6.60 Item #1 source-pin audit, read-only advisory mode, `production_gate: HOLD`)

## Goal and scope

Add a deterministic, stdlib-only, fail-closed source-pin audit qualifier
(`standard/source_pin_audit.py:audit_source_pin_records`) and unit tests
(`tests/test_source_pin_audit.py`). Classifies evidence source-pin records into
`OK_AT_MERGE`, `DRIFT_OR_MISMATCH`, and `HOLD_INVALID_RECORD`, counts unique
criterion IDs, unique file refs, duplicates, and fixture check matches without
ever promoting or granting acceptance.

## Non-goals

- Modifying `operations/dockuri.json` or `tests/test_dockuri_manifest.py` (reserved by active `ticket-032`).
- Modifying foreign worktrees `ticket-032` or `registry-dsl--verify-registry-compat`.
- Granting execution, approval, auto-import, or publication authority.

## Acceptance criteria

- [x] AC-01: `standard/source_pin_audit.py` implements `audit_source_pin_records` with secret/host-path/Luhn-PAN scanning, duplicate ID detection, fixture match counting, and 14 required HOLD/non-authority output keys.
- [x] AC-02: `tests/test_source_pin_audit.py` covers `OK_AT_MERGE`, file digest drift, fixture mismatch, `require_same_pr`, duplicate IDs, malformed/empty input, security scans (allowing non-Luhn IDs), and determinism.
- [x] AC-03: `ruff check`, full `tests` suite, `wellman check`, and `./project/governance-check.sh` (`GOV-PASS`) pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
