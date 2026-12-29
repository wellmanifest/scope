# Ticket 020: Add fail-closed JSON envelope adapter for DockURI criterion_readback

- **ID**: ticket-020
- **Workstream**: integration
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Close the sole JSON-invocation gap (`1/18`) found in the Atlas r6.52 P3 isolated synthetic
invocation audit: `operations/dockuri.json` bound `criterion_readback` (`inputSchema:
{criterion: object, now: string}`) directly to `standard/criterion_readback.py:readback`,
which requires in-process Python `Criterion`, `Reader`, and `evaluate` callbacks.

Add a pure, fail-closed `readback_envelope(criterion, now)` function that:
1. Validates `now` (strict RFC3339 UTC), secret-freedom (`assert_secret_free`), and
   `Criterion` subject shape (`_subject`), returning `UNKNOWN` / `INVALID_INPUT` on error.
2. Returns `UNKNOWN` / `FUTURE_PUBLICATION` when `now < merged_at`.
3. Returns `UNKNOWN` / `UNTRUSTED_CALLER_JSON_NO_READER` even for fully valid caller JSON,
   preserving the trust boundary that caller JSON can NEVER yield `VERIFIED` or `FAILED`.

Repoint `operations/dockuri.json` `criterion_readback.runtimeRef` to
`standard/criterion_readback.py:readback_envelope` and add conformance tests in
`tests/test_dockuri_manifest.py`.

## Non-goals

- Do not modify `readback(criterion, *, reader, evaluate, now)` or existing dataclasses/helpers.
- Do not modify `dsl-manifest.json` or `schemas/*`.
- Do not grant execution, closure, or publication authority from caller JSON.

## Acceptance criteria

- [ ] AC-01: `criterion_readback` in `operations/dockuri.json` is JSON-invocable via `readback_envelope`, matches its declared `outputSchema`, and never returns `VERIFIED`/`FAILED` from caller JSON.
- [ ] AC-02: All unit tests pass (`0` skipped), `wellman check` reports `0` errors, and `./project/governance-check.sh` reports `GOV-PASS`.
