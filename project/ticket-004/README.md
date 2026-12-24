# Ticket 004: Verify project tree paths against scopes and declare availability (SC-01)

- **ID**: ticket-004
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-23

## Goal and scope

Scope task SC-01 (P0) from the package `Scope-Ecosystem-2026-12-23-r4.9`: validate the
mapping of a path to its scope in the CI of a package, and state availability explicitly.

A project tree could not say whether a repository was read or only named, and nothing
compared the tree with the directories of its package. Project nodes now accept
`availability` and `revision`, and `standard/conformance.py --root` checks a package.

The change needs `ticket-003`, which gives the `integration` workstream the paths of the
standard.

## Acceptance criteria

- [x] AC-01: Every entry has a directory whose `scope.json` declares the same URI, and every project directory has an entry.
- [x] AC-02: An entry of an unavailable repository is marked `reference` and cannot carry a revision; `available` needs an exact commit.
- [x] AC-03: Every document that was valid in `0.3.0` stays valid.
- [x] AC-04: The check passes on the r4.9 package with statuses from its `source-lock.json` (70 projects: 44 available, 26 reference) and rejects the published tree, which has no statuses.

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
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
