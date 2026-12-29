# Ticket 046: source-diff-markdown

- **ID**: ticket-046
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add standalone `standard/source_diff_markdown.py` with
`render_source_diff_markdown(diff_doc)` (leaving `dsl-manifest.json`-pinned
files and `standard/source_diff.py` untouched) and register
`proc://wellmanifest-scope/render-source-diff-markdown/v1` as the 22nd pure
DockURI op.

## Acceptance criteria

- [x] AC-01: Standalone renderer validates schema, audience, status, digests, HOLD invariants, and secret/path/PAN patterns; `test_dsl_manifest.py` and `test_dockuri_manifest.py` pass with 22 operations.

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
