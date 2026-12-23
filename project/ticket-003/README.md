# Ticket 003: Own the standard, schemas and release files in the integration workstream

- **ID**: ticket-003
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-23

## Goal and scope

`standard/**`, `schemas/**` and `dsl-manifest.json` are the normative core of this
pack, but no workstream owned them, so the allocator refused every ticket that
changes the standard (`GOV-WORK-START-001`). One release also needs `README.md`,
`CHANGELOG.md` and `tests/**`, which belonged to two other workstreams.

The `integration` workstream now owns all of these paths, the same layout as
`wellmanifest/uriprocess`. No other setting changes. This unblocks Scope task
SC-01.

## Acceptance criteria

- [x] AC-01: Each path of a standard release is owned by exactly one workstream.
- [x] AC-02: Only `coordination.workstreams.*.ownedPaths` changes in the manifest.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | M |
| Estimated effort | 52 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
