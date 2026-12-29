# Ticket 044: criterion-readback-markdown

- **ID**: ticket-044
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add standalone `standard/criterion_readback_markdown.py` with
`render_criterion_readback_envelope_markdown(envelope)` (leaving
`dsl-manifest.json`-pinned `standard/criterion_readback.py` untouched) and
register `proc://wellmanifest-scope/render-criterion-readback-markdown/v1` as the
20th pure DockURI catalog operation.

## Acceptance criteria

- [x] AC-01: Standalone renderer validates state, reason, items, HOLD invariants, and secret/path/PAN patterns; `test_dsl_manifest.py` and `test_dockuri_manifest.py` pass with 20 operations.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
