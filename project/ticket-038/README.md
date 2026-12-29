# Ticket 038: add-domain-catalog-split-markdown-renderer-and-dockuri-op

- **ID**: ticket-038
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `render_domain_catalog_split_markdown(report)` to `standard/domain_catalog_split.py` and register it as the 16th read-only catalog op (`proc://wellmanifest-scope/render-domain-catalog-split-markdown/v1`) in `operations/dockuri.json`, with unit and manifest smoke tests.

## Acceptance criteria

- [x] AC-01: Deterministic Markdown rendering with single-pass escaping and fail-closed schema/secret/host-path/Luhn-PAN checks.
- [x] AC-02: DockURI manifest declares 16 unique read-only ops and smoke test passes.
