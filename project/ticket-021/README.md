# Ticket 021: Add read-only signed session continuity and worktree protection evaluator for Atlas r6.57

- **ID**: ticket-021
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement the stdlib-only read-only signed metadata session continuity and
worktree protection evaluator from Atlas r6.57 Priority 5
(`SESSION-CONTINUITY-PLAN.md`) in `standard/session_continuity.py` with tests
in `tests/test_session_continuity.py`.

Enforces `PT3M` (`180s`) cadence / `PT6M` (`360s`) overlapping half-open UTC
`[start, end)` frames, monotonic per-producer sequences, opaque `worktree_ref`,
exact `event_id` deduplication vs conflicting digest rejection, staleness ->
`UNKNOWN` without releasing leases, disjoint-ticket parallel work allowance,
`DEFER_CONFLICT` on changed plans over active worktrees, independent terminal
release checks on `FINISHED`, dynamic secret/host-path/PAN/raw-session-key
rejection, and full advisory `HOLD` invariants.

Authorization: `SESSION_EXECUTION_AUTHORIZATION` (Atlas r6.57 continuation).

## Acceptance criteria

- [ ] AC-01: `standard/session_continuity.py` exposes `evaluate_session_continuity` (stdlib-only, deterministic `readback_digest`, all HOLD/zero-authority invariants).
- [ ] AC-02: `tests/test_session_continuity.py` and the full existing `tests/` suite pass with zero failures and zero skips; `ruff check` passes.
- [ ] AC-03: `./project/governance-check.sh` reports `GOV-PASS` with 0 errors and 0 warnings.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
