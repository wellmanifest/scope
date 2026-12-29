# Ticket 031: Add read-only independent criterion acceptance qualifier and DockURI entry for Atlas r6.60

- **ID**: ticket-031
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user `kontynuuj`, Scope Ecosystem Atlas r6.60 Item #1 independent acceptance qualification, read-only advisory mode, `production_gate: HOLD`)

## Goal and scope

Add a deterministic, stdlib-only, fail-closed independent criterion acceptance
qualifier (`standard/independent_acceptance_qualifier.py`) and register it as the
10th operation (`proc://wellmanifest-scope/qualify-independent-criterion-acceptance/v1`)
in `operations/dockuri.json`. Distinguish PR code reviews (e.g. UR-01 PR #12
`D-010-5124`), unreviewed/self-merged items (`UNKNOWN_UNREVIEWED_OR_SELF_MERGED`),
and full criterion+digest independent verifier records
(`QUALIFIED_INDEPENDENT_DECISION`) without ever fabricating or granting acceptance.

## Non-goals

- Mutating acceptance state, issuing approvals, or auto-importing criteria.
- Touching foreign worktree `registry-dsl--verify-registry-compat`.
- Reading raw host session logs or leaking host paths/secrets.

## Acceptance criteria

- [x] AC-01: `standard/independent_acceptance_qualifier.py` implements `qualify_independent_criterion_acceptance` with secret/host-path/Luhn-PAN scanning, exact digest/pin validation, deterministic classification, and 15 required HOLD/non-authority output keys.
- [x] AC-02: `operations/dockuri.json` registers `qualify_independent_criterion_acceptance` with closed schemas and `tests/test_dockuri_manifest.py` verifies count 10, callable resolution, HOLD invariants, and smoke invocation.
- [x] AC-03: `tests/test_independent_acceptance_qualifier.py`, full unit tests, `ruff`, `wellman check`, and `./project/governance-check.sh` (`GOV-PASS`) pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
