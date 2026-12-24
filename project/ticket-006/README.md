# Ticket 006: Check Python and ESM with shared scope and tree vectors (SC-03)

- **ID**: ticket-006
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-24

## Goal and scope

Scope task SC-03 from the package `Scope-Ecosystem-2026-12-24-r5.2`: one fixture runner for
Python and ESM that covers the allowed scopes and trees.

The ESM reference had no tree validator and differed from Python in two places: the parents
of a user scope and the characters ignored around an address. Both are fixed and covered.

## Acceptance criteria

- [x] AC-01: Project, workspace and user levels have an explicit expected result that Python and ESM both return.
- [x] AC-02: Wrong parent relations in a tree give the same diagnostic code in both runtimes.
- [x] AC-03: A difference, or an ESM run that did not happen, fails `--parity`.
- [x] AC-04: The specification names the documents that only the Python validator checks.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 68/100 |
| Complexity | L |
| Estimated effort | 70 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
