# Ticket 035: Register audit_source_pin_records in Scope DockURI manifest

- **ID**: ticket-035
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user `kontynuuj`, Scope Ecosystem Atlas r6.60/r6.61 DockURI registration, read-only advisory mode, `production_gate: HOLD`)

## Goal and scope

Register `standard/source_pin_audit.py:audit_source_pin_records` as the 13th
operation (`proc://wellmanifest-scope/audit-source-pins/v1`) in
`operations/dockuri.json`, and extend `tests/test_dockuri_manifest.py` to verify
count `13`, closed schemas, HOLD invariants, and smoke invocation.

## Non-goals

- Modifying `standard/*` or foreign worktree `registry-dsl--verify-registry-compat`.
- Granting execution, approval, auto-import, or publication authority.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` registers `audit_source_pin_records` with closed schemas and all 14 required HOLD/non-authority output keys.
- [x] AC-02: `tests/test_dockuri_manifest.py` verifies count `13`, callable resolution, HOLD consts, and smoke invocation.
- [x] AC-03: `ruff check`, full `tests` suite, `wellman check`, and `./project/governance-check.sh` (`GOV-PASS`) pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
