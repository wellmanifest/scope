# Ticket 026: Use Luhn PAN validation in local_session_metadata collector

- **ID**: ticket-026
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Fix the false-positive `payment_card_pan_forbidden` finding observed during live read-only round-trip testing of `standard/local_session_metadata.py:collect_local_session_metadata` on real `.subactor/leases/*.json` files (triggered by a 14-digit hyphenated non-Luhn `ownerSession` identifier).

Add standard Luhn mod-10 validation (`_passes_luhn` and `_has_luhn_pan`) so Luhn-valid 13–19 digit PANs remain rejected while non-Luhn numeric session identifiers pass cleanly.

## Acceptance criteria

- [x] AC-01: `_scan_payload` in `standard/local_session_metadata.py` flags `payment_card_pan_forbidden` only for Luhn-valid 13–19 digit matches.
- [x] AC-02: `tests/test_local_session_metadata.py` verifies both non-Luhn `ownerSession` acceptance and Luhn-valid PAN rejection.
- [x] AC-03: `ruff`, full `unittest` suite, `wellman check`, and `./project/governance-check.sh` report `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
