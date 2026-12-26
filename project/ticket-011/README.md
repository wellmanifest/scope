# Ticket 011: Bump docs.json adoption pin to wellmanifest/docs 0.7.0 (3c44d73f)

- **ID**: ticket-011
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Update `.governance/docs.json` from `wellmanifest/docs` `aa92136b4e94f48355c39fb206286aba024c6aa4`
to `3c44d73f5c8c80d4db7c46777b9fc82439343d3f` (`policy.json` `0.7.0`,
`sha256:40744f7fadc83d1b38ddd370f6dabd7de13d7b0ee718aaad79057a929b4c1239`).

## Acceptance criteria

- [x] AC-01: `wellmanifest/docs` `check.py --standard-revision 3c44d73f5c8c80d4db7c46777b9fc82439343d3f` passes with `ok: true` and 0 findings, `unittest` passes, and `./project/governance-check.sh --actor agent` passes.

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
