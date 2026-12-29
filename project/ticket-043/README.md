# Ticket 043: package-documents-markdown

- **ID**: ticket-043
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add standalone `standard/package_documents_markdown.py` with
`render_package_documents_report_markdown(report)` (leaving
`dsl-manifest.json`-pinned `standard/package_documents.py` untouched) and
register `proc://wellmanifest-scope/render-package-documents-report-markdown/v1`
as the 19th pure DockURI catalog operation.

## Acceptance criteria

- [x] AC-01: Standalone renderer validates report schema, `ok` consistency, HOLD invariants, and secret/path/PAN patterns; `test_dsl_manifest.py` and `test_dockuri_manifest.py` pass with 19 operations.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 52 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
