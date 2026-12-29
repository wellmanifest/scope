# Ticket 022: Register evaluate_session_continuity in Scope DockURI manifest

- **ID**: ticket-022
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user requested continuing Atlas r6.57 deliverables with `cotutorial` for decisions and operations)

## Goal and scope

Register `standard/session_continuity.py:evaluate_session_continuity` (merged in PR #25) in
`operations/dockuri.json` as the 7th read-only catalog operation
(`proc://wellmanifest-scope/evaluate-session-continuity/v1`) and verify its closed schemas,
HOLD invariants, and synthetic invocation in `tests/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` exposes `evaluate_session_continuity` with exact closed input/output schemas and HOLD constants (`authority: "advisory_only"`, `grants_execution_authority: false`, `auto_takeover: false`, `auto_lease_release: false`, `auto_import: false`, `acceptance_granted: false`, `production_gate: "HOLD"`), and all unit tests pass.
- [x] AC-02: `wellman check` and `./project/governance-check.sh` pass with 0 governance errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
