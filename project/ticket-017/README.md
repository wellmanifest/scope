# Ticket 017: Add read-only DockURI operations manifest for Scope readback and receipts

- **ID**: ticket-017
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

`SESSION_EXECUTION_AUTHORIZATION`: User requested continuation from Atlas
r6.48 (`readback/registry-gaps.json`: `GAP-REG-SCOPE-REV-002`,
`GAP-REG-BUNDLE-007`, `integration` workstream).

Scope (repo-relative):
- `operations/dockuri.json`: closed read-only DockURI manifest (`wellmanifest.dockuri/manifest/v1`, `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`) declaring 4 read/pure operations (`read_project_scope_revision`, `criterion_readback`, `export_return_receipt`, `verify_return_receipt`) bound to existing callables under `standard/`.
- `tests/test_dockuri_manifest.py`: strict JSON, secret-free, schema/authority/audience (`owner`), and dynamic `runtimeRef` callable tests.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares 4 unique `proc://wellmanifest-scope/.../v1` pure/read operations with closed input/output schemas and `grants_execution_authority: false`.
- [x] AC-02: `export_return_receipt` includes `"owner"` in `audience` enum.
- [x] AC-03: Every `runtimeRef` resolves to a live callable under `standard/`.
- [x] AC-04: `pytest -q tests/`, `./project/governance-check.sh`, and `wellman check` pass.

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
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
