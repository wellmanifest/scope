# Ticket 023: Publish versioned criterion evidence PR-19.json for PE-01

- **ID**: ticket-023
- **Owner**: tom-sapletta-com
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Publish versioned read-only criterion evidence `docs/evidence/PR-19.json` (`wellmanifest.urg/criterion-evidence-record/v1alpha1`) binding four `wellmanifest/scope/pe-01` criteria (`#r64-contract-receipt:0056c31470d99c0f`, `#r65-1-persistent-admin:8a95020c358ab8fa`, `#r68-residual:e1e3602d3849bf19`, `#r612-residual:a864de146f3eddf0`) to merged PR #19 (`e0dc040eff44916156bb7ea462953d3b3acbb7f9`, `app/ifuri-validator-agent` review `PRR_kwDOWJIMWc8AAAABhfxkaA`) and PR #17 (`405d71c8d4556ac9c7d93021ebf9c29b358c5c70`, `PRR_kwDOWJIMWc8AAAABhH98aA`), pinning `standard/return_receipt.py` and `standard/criterion_readback.py` SHA-256 digests without granting execution authority or formal acceptance (`production_gate: HOLD`).

## Acceptance criteria

- [x] AC-01: `docs/evidence/PR-19.json` passes strict duplicate-key JSON, SHA-256 pin, distinct verifier, and `HOLD` flag checks.
- [x] AC-02: `test_criterion_readback.py` (`11` tests) and `test_return_receipt.py` (`7` tests) pass with 0 failures.
- [x] AC-03: `./project/governance-check.sh` and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
