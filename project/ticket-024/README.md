# Ticket 024: Add opt-in read-only local session metadata collector and DockURI entry for Atlas r6.58

- **ID**: ticket-024
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Add stdlib-only read-only opt-in local session metadata collector `standard/local_session_metadata.py` (Atlas r6.58 item 6 / `SESSION-CONTINUITY-PLAN.md`), unit tests `tests/test_local_session_metadata.py`, and register `proc://wellmanifest-scope/collect-local-session-metadata/v1` in `operations/dockuri.json` (`7 -> 8` operations) with tests in `tests/test_dockuri_manifest.py`.

Reads ONLY `<repo_root>/.subactor/leases/*.json` with explicit `consent_ref`, rejects symlinks/raw session keys/secret patterns/host paths/PANs, pseudonymizes actor/session/worktree identifiers, never exposes `repo_root`, never trusts local `phase == "released"` as verified terminal release, and always returns HOLD invariants.

## Acceptance criteria

- [x] AC-01: `standard/local_session_metadata.py` implements `collect_local_session_metadata(...)` compatible with `evaluate_session_continuity(...)`.
- [x] AC-02: `operations/dockuri.json` registers `proc://wellmanifest-scope/collect-local-session-metadata/v1` with closed schemas and HOLD invariants.
- [x] AC-03: `ruff`, unit tests (0 skips), `wellman check`, and `./project/governance-check.sh` report `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
