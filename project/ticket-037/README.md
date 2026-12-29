# Ticket 037: add-source-pin-audit-markdown-renderer-and-dockuri-op

- **ID**: ticket-037
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `render_source_pin_audit_markdown(report)` to `standard/source_pin_audit.py` and register it as the 15th read-only catalog op (`proc://wellmanifest-scope/render-source-pin-audit-markdown/v1`) in `operations/dockuri.json`, with unit and manifest smoke tests.

## Acceptance criteria

- [x] AC-01: Deterministic Markdown rendering with single-pass escaping and fail-closed schema/secret/host-path/Luhn-PAN checks.
- [x] AC-02: DockURI manifest declares 15 unique read-only ops and smoke test passes.
