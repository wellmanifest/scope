# Ticket 028: Add deterministic Markdown renderer for session continuity readback

- **ID**: ticket-028
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `render_session_continuity_markdown()` to `standard/session_continuity.py` with cell escaping, fail-closed payload scanning, `REVIEW_UNKNOWN` recommendation rendering, and explicit HOLD / `auto_takeover: false` / `auto_lease_release: false` invariants, plus unit tests in `tests/test_session_continuity.py`.

## Acceptance criteria

- [x] AC-01: Deterministic Markdown rendering, empty-frame `REVIEW_UNKNOWN` output, cell escaping, and schema/secret fail-closed rejection pass tests without altering evaluation logic.
